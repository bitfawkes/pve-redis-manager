package PVE::RedisManager::FWStatus;
# Stato di ENFORCEMENT del firewall PVE (fail-closed).
#
# Distingue in modo dimostrabile tre stati:
# - CONFIGURED: le regole sono configurate ma non c'e' prova che siano
#   applicate nel kernel;
# - ENFORCED: le regole sono applicate e verificate nel ruleset effettivo e
#   non ci sono errori recenti del backend;
# - BLOCKED: il firewall non funziona o l'enforcement non e' dimostrabile.
# Fail-closed: se lo stato non e' 'enforced', secure e' SEMPRE falso.
#
# Tutti i comandi eseguiti sono di SOLA LETTURA: systemctl is-active/is-enabled,
# journalctl, uname, lsmod, modinfo, iptables -S, nft list ruleset.
# Nessuna regola viene aggiunta, modificata o rimossa.
#
# Parita' funzionale con prm/fwstatus.py.

use strict;
use warnings;
use JSON::PP ();

use PVE::RedisManager::Instances;

my $IAAS       = 'info';
my $CONFIGURED = 'configured';
my $ENFORCED   = 'enforced';
my $BLOCKED    = 'blocked';

my $NFT_DISABLE_FLAG = '/run/proxmox-nftables-firewall-force-disable';
my $NFT_BIN          = '/usr/libexec/proxmox/proxmox-firewall';

# Estensioni netfilter indispensabili al ruleset di pve-firewall.
my @REQUIRED_EXTENSIONS = qw(connmark conntrack mark physdev set);

# pve-firewall applica almeno la catena base PVEFW-FORWARD: la sola presenza
# del servizio attivo non prova nulla.
my @MANAGED_RULESET_MARKERS = qw(PVEFW-FORWARD PVEFW-INPUT PVEFW-OUTPUT);

my @LOG_MARKERS = (
    'iptables-restore: line', 'nft: failed', 'failed to apply',
    'status update error', 'missing kernel module', 'could not load match',
    "can't initialize", 'can not initialize', 'No chain/target/match',
    'Extension', 'ERROR:',
);

sub iaas_state       { return $IAAS }
sub configured_state { return $CONFIGURED }
sub enforced_state   { return $ENFORCED }
sub blocked_state    { return $BLOCKED }
sub required_extensions { return [ @REQUIRED_EXTENSIONS ] }
sub managed_ruleset_markers { return [ @MANAGED_RULESET_MARKERS ] }
sub log_markers { return [ @LOG_MARKERS ] }
sub nft_disable_flag { return $NFT_DISABLE_FLAG }
sub nft_binary { return $NFT_BIN }

sub now {
    my @t = localtime();
    return sprintf('%04d-%02d-%02dT%02d:%02d:%02d',
                   $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
}

# ---------------------------------------------------------------------------
# Esecuzione comandi (solo lettura)
# ---------------------------------------------------------------------------

# Esegue un comando e restituisce (rc, stdout, stderr). Mai shell.
sub _run {
    my ($cmd, $timeout) = @_;
    $timeout = 8 if !defined $timeout;
    return (127, '', 'comando assente') if ref $cmd ne 'ARRAY' || !@$cmd;

    my $bin = PVE::RedisManager::Instances::_which($cmd->[0]);
    return (127, '', "$cmd->[0] non trovato") if !defined $bin;

    my ($rc, $out, $err) = PVE::RedisManager::Instances::_capture(
        $bin, @$cmd[ 1 .. $#$cmd ], { timeout => $timeout });
    $out = '' if !defined $out;
    $err = '' if !defined $err;
    return ($rc, $out, $err);
}

sub _trim {
    my ($s) = @_;
    $s = '' if !defined $s;
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;
    return $s;
}

# ---------------------------------------------------------------------------
# Stato dei servizi
# ---------------------------------------------------------------------------

sub service_state {
    my ($unit) = @_;
    my ($rc, $out) = _run([ 'systemctl', 'is-active', $unit ]);
    # 3 = inactive: esito valido, non un guasto del comando
    my $cmd_failed = ($rc == 0 || $rc == 3) ? 0 : 1;
    my $active = $cmd_failed ? 'unknown' : (_trim($out) ne '' ? _trim($out) : 'unknown');

    my ($rc2, $out2) = _run([ 'systemctl', 'is-enabled', $unit ]);
    my $en_failed = ($rc2 == 0 || $rc2 == 1) ? 0 : 1;
    my $enabled = $en_failed ? 'unknown' : (_trim($out2) ne '' ? _trim($out2) : 'unknown');

    return {
        active        => $active,
        enabled       => $enabled,
        indeterminate => ($cmd_failed || $en_failed) ? JSON::PP::true : JSON::PP::false,
    };
}

# Righe del journal che contengono un marker di errore (ultime 10).
sub journal_errors {
    my ($unit, $minutes) = @_;
    $minutes = 15 if !defined $minutes;
    # Formato ISO invece di "15 min ago": quest'ultimo contiene SPAZI che la
    # validazione degli argomenti (PVE::RedisManager::Exec) rifiuta, perche'
    # l'API gira sotto il taint mode di pveproxy. journalctl accetta sia
    # "YYYY-MM-DD HH:MM:SS" sia il formato ISO con la 'T', che e' privo di
    # spazi: si usa quello.
    require POSIX;
    my $since = POSIX::strftime('%Y-%m-%dT%H:%M:%S',
                                localtime(time() - int($minutes) * 60));
    my ($rc, $out) = _run(
        [ 'journalctl', '-u', $unit, '--since', $since,
          '--no-pager', '-o', 'cat' ], 15);

    my @hits;
    for my $ln (split(/\n/, $out)) {
        next if _trim($ln) eq '';
        for my $m (@LOG_MARKERS) {
            if (index($ln, $m) >= 0) { push @hits, $ln; last }
        }
    }
    return [] if !@hits;
    my $start = @hits > 10 ? $#hits - 9 : 0;
    return [ @hits[ $start .. $#hits ] ];
}

sub running_kernel {
    my ($rc, $out) = _run([ 'uname', '-r' ]);
    my $k = _trim($out);
    return $k eq '' ? undef : $k;
}

sub modules_dir_present {
    my ($kernel) = @_;
    $kernel = running_kernel() if !defined $kernel || $kernel eq '';
    return (0, undef) if !defined $kernel;
    my $d = "/lib/modules/$kernel";
    return (-d $d ? 1 : 0, $d);
}

# Verifica che le estensioni richieste siano CARICATE o CARICABILI.
# Caricato in lsmod -> 'loaded'; assente ma modinfo lo risolve -> 'available';
# comando non eseguibile -> 'unknown' (NON si assume "assente").
sub modules_available {
    my ($extensions) = @_;
    $extensions //= [ @REQUIRED_EXTENSIONS ];

    my ($rc, $out) = _run( [ 'lsmod' ] );
    my $lsmod_ok = ($rc == 0) ? 1 : 0;
    my %loaded;
    my @lines = split(/\n/, $out);
    shift @lines if @lines;   # prima riga = intestazione
    for my $ln (@lines) {
        my @f = split(' ', $ln);
        $loaded{ $f[0] } = 1 if @f && defined $f[0] && $f[0] ne '';
    }

    my %result;
    for my $ext (@$extensions) {
        my $mod = "xt_$ext";
        if ($lsmod_ok && $loaded{$mod}) {
            $result{$ext} = { state => 'loaded', module => $mod };
            next;
        }
        my ($rc2, $out2, $err2) = _run([ 'modinfo', '-F', 'filename', $mod ]);
        my $trim_out = _trim($out2);
        if ($rc2 == 0 && $trim_out ne '' && index($err2, 'ERROR') < 0) {
            $result{$ext} = { state => 'available', module => $mod,
                              path => $trim_out };
        } elsif ($rc2 != 0 && $rc2 != 1) {
            my $msg = _trim($err2) ne '' ? _trim($err2) : $trim_out;
            $result{$ext} = { state => 'unknown', module => $mod,
                              error => substr($msg, 0, 200) };
        } else {
            my $msg = _trim($err2) ne '' ? _trim($err2) : $trim_out;
            $result{$ext} = { state => 'missing', module => $mod,
                              error => substr($msg, 0, 200) };
        }
    }
    return \%result;
}

# Backend iptables: versione e se e' legacy.
sub iptables_cmd {
    my ($rc, $out) = _run([ 'iptables', '--version' ]);
    my $v = _trim($out);
    $v = 'unknown' if $v eq '';
    return ($v, (index($v, 'legacy') >= 0 ? 1 : 0));
}

# Ruleset iptables effettivo. Restituisce (testo|undef, errore).
sub iptables_ruleset {
    my ($rc, $out, $err) = _run([ 'iptables', '-S' ]);
    if ($rc != 0 || _trim($out) eq '') {
        my $msg = _trim($err);
        $msg = _trim($out) if $msg eq '';
        $msg = 'output vuoto' if $msg eq '';
        return (undef, substr($msg, 0, 200));
    }
    return ($out, '');
}

# Ruleset nft effettivo. Restituisce il testo o undef.
sub nft_ruleset {
    my ($rc, $out) = _run([ 'nft', 'list', 'ruleset' ]);
    return undef if $rc != 0 || _trim($out) eq '';
    return $out;
}

# Il ruleset contiene le catene base generate da pve-firewall?
sub ruleset_managed_iptables {
    my ($ipt_text) = @_;
    return 0 if !defined $ipt_text || $ipt_text eq '';
    for my $m (@MANAGED_RULESET_MARKERS) {
        return 1 if index($ipt_text, $m) >= 0;
    }
    return 0;
}

# Regole PVE in nft: il backend proxmox-firewall usa una tabella propria.
sub nft_proxmox_present {
    my ($nft_text) = @_;
    return 0 if !defined $nft_text || $nft_text eq '';
    return ($nft_text =~ /table\s+\w+\s+proxmox|\bproxmox-firewall\b/) ? 1 : 0;
}

# Catena per-host VM/CT presente ed effettivamente popolata.
# pve-firewall genera PVEFW-<vmid>-{IN,OUT} con la prima regola
# -j CONNMARK --set-mark <vmid>.
sub vm_rules_present_iptables {
    my ($vmid, $ipt_text) = @_;
    return (0, 'ruleset iptables non leggibile')
        if !defined $ipt_text || $ipt_text eq '';

    my $v = int($vmid);
    my @chains = grep { /^-N PVEFW-\Q$v\E-/ } split(/\n/, $ipt_text);
    if (!@chains) {
        return (0, "catena PVEFW-$v-* assente nel ruleset iptables "
                 . "(regole configurate ma non applicate)");
    }
    my @marks = grep { index($_, "--set-mark $v") >= 0 } split(/\n/, $ipt_text);
    if (!@marks) {
        return (0, "catena PVEFW-$v-* presente ma senza marking CONNMARK");
    }
    return (1, scalar(@chains) . " catene PVEFW-$v-* con marking applicato");
}

sub vm_rules_present_nft {
    my ($vmid, $nft_text) = @_;
    return (0, 'ruleset nft non leggibile')
        if !defined $nft_text || $nft_text eq '';
    return (0, 'nessuna tabella Proxmox nel ruleset nft')
        if !nft_proxmox_present($nft_text);
    my $v = int($vmid);
    return (1, "regole per vmid $v presenti nel ruleset nft")
        if $nft_text =~ /\b\Q$v\E\b/;
    return (0, "ruleset nft senza riferimenti al vmid $v");
}

# Backend effettivo. Non determinabile -> 'unknown' (il chiamante lo tratta
# come BLOCKED: non si assume mai iptables per comodita').
sub backend_info {
    my $nft_flag = -e $NFT_DISABLE_FLAG ? 1 : 0;
    my $nft_bin  = (-f $NFT_BIN && -x $NFT_BIN) ? 1 : 0;
    my $nft_svc  = service_state('proxmox-firewall');
    my $pve_svc  = service_state('pve-firewall');
    my $pve_active = ($pve_svc->{active} eq 'active') ? 1 : 0;
    my $nft_active = ($nft_svc->{active} eq 'active') ? 1 : 0;

    my $backend;
    if ($pve_active && $nft_active) {
        $backend = 'unknown';
    } elsif ($nft_flag && $nft_active) {
        $backend = 'unknown';
    } elsif ($nft_bin && !$nft_flag && $nft_active) {
        $backend = 'nftables';
    } elsif ($pve_active) {
        $backend = 'iptables';
    } elsif ($nft_flag) {
        $backend = 'iptables (force-disable nft presente)';
    } else {
        $backend = 'unknown';
    }

    return {
        backend                => $backend,
        nft_force_disable_flag => $nft_flag ? JSON::PP::true : JSON::PP::false,
        nft_binary             => $nft_bin ? JSON::PP::true : JSON::PP::false,
        pve_firewall           => $pve_svc,
        proxmox_firewall       => $nft_svc,
        iptables_version       => (iptables_cmd())[0],
    };
}

# ---------------------------------------------------------------------------
# Valutazione
# ---------------------------------------------------------------------------

sub status {
    my ($vmids) = @_;
    $vmids //= [];
    my $checked_at = now();

    my $backend = backend_info();
    my $kernel  = running_kernel();
    my ($mod_dir_ok, $mod_dir) = modules_dir_present($kernel);
    my $mods = modules_available();

    my @missing = sort grep { $mods->{$_}{state} eq 'missing' } keys %$mods;
    my @unknown_mods = sort grep { $mods->{$_}{state} eq 'unknown' } keys %$mods;

    my $errors     = journal_errors('pve-firewall');
    my $nft_errors = journal_errors('proxmox-firewall');

    my ($ipt_text, $ipt_err) = iptables_ruleset();
    my $nft_text = nft_ruleset();

    my $backend_name = $backend->{backend};
    my $use_nft      = ($backend_name eq 'nftables') ? 1 : 0;
    my $use_iptables = (index($backend_name, 'iptables') == 0) ? 1 : 0;

    my $configured_any = scalar(@$vmids) ? 1 : 0;
    my $pve_active = ($backend->{pve_firewall}{active} eq 'active') ? 1 : 0;
    my $nft_active = ($backend->{proxmox_firewall}{active} eq 'active') ? 1 : 0;
    my $pvefw_enabled = ($pve_active || $nft_active) ? 1 : 0;

    my $ruleset_readable = 0;
    if ($use_iptables) { $ruleset_readable = defined $ipt_text ? 1 : 0 }
    elsif ($use_nft)   { $ruleset_readable = defined $nft_text ? 1 : 0 }

    my %details = (
        kernel               => $kernel,
        modules_dir          => $mod_dir,
        modules_dir_present  => $mod_dir_ok ? JSON::PP::true : JSON::PP::false,
        modules              => $mods,
        missing_modules      => \@missing,
        unknown_modules      => \@unknown_mods,
        apply_errors         => $errors,
        nft_apply_errors     => $nft_errors,
        ruleset_readable     => $ruleset_readable ? JSON::PP::true : JSON::PP::false,
        ruleset_applied      => JSON::PP::false,
        backend              => $backend,
        vmids                => [ @$vmids ],
        per_vmid             => {},
    );

    my @reasons;
    my $level = $ENFORCED;

    if (!defined $kernel) {
        $level = $BLOCKED;
        push @reasons, 'kernel in esecuzione non determinabile (uname -r)';
    }
    if (!$pvefw_enabled) {
        $level = $BLOCKED;
        push @reasons, "servizio firewall non attivo: pve-firewall="
                     . "$backend->{pve_firewall}{active}, proxmox-firewall="
                     . "$backend->{proxmox_firewall}{active}";
    }
    if ($backend_name eq 'unknown') {
        $level = $BLOCKED;
        if ($pve_active && $nft_active) {
            push @reasons, 'backend firewall non determinabile: pve-firewall '
                         . 'e proxmox-firewall entrambi attivi';
        } elsif ($backend->{nft_force_disable_flag} && $nft_active) {
            push @reasons, 'backend firewall non determinabile: flag '
                         . 'force-disable nft presente ma servizio '
                         . 'proxmox-firewall ancora attivo';
        } else {
            push @reasons, "backend firewall non determinabile: verifica "
                         . "dell'enforcement impossibile";
        }
    }
    if (@missing) {
        $level = $BLOCKED;
        my $msg = 'moduli kernel mancanti per il kernel in esecuzione ('
                . $kernel . '): ' . join(', ', @missing);
        $msg .= " — directory $mod_dir assente" if !$mod_dir_ok;
        push @reasons, $msg;
    } elsif (@unknown_mods) {
        $level = $BLOCKED;
        push @reasons, 'stato dei moduli kernel non determinabile: '
                     . join(', ', @unknown_mods);
    } elsif (!$mod_dir_ok) {
        $level = $BLOCKED;
        push @reasons, "directory moduli $mod_dir assente per il kernel "
                     . "in esecuzione";
    }
    if (@$errors) {
        $level = $BLOCKED;
        push @reasons, 'errori recenti di applicazione pve-firewall: '
                     . substr($errors->[-1], 0, 180);
    }
    if (@$nft_errors) {
        $level = $BLOCKED;
        push @reasons, 'errori recenti proxmox-firewall: '
                     . substr($nft_errors->[-1], 0, 180);
    }

    # --- prova che il ruleset sia EFFETTIVAMENTE quello gestito da PVE ---
    if ($use_iptables) {
        if (!defined $ipt_text) {
            $level = $BLOCKED;
            push @reasons, 'ruleset iptables non leggibile o vuoto'
                         . ($ipt_err ne '' ? ": $ipt_err" : '');
        } elsif (!ruleset_managed_iptables($ipt_text)) {
            $level = $BLOCKED;
            push @reasons, 'ruleset iptables senza catene PVE (PVEFW-*): '
                         . 'regole non applicate';
        } else {
            $details{ruleset_applied} = JSON::PP::true;
        }
    } elsif ($use_nft) {
        if (!defined $nft_text) {
            $level = $BLOCKED;
            push @reasons, 'ruleset nft non leggibile o vuoto';
        } elsif (!nft_proxmox_present($nft_text)) {
            $level = $BLOCKED;
            push @reasons, 'ruleset nft senza tabella Proxmox: regole '
                         . 'non applicate';
        } else {
            $details{ruleset_applied} = JSON::PP::true;
        }
    }

    # verifica REGOLE EFFETTIVE per i vmid richiesti
    if ($configured_any) {
        for my $vmid (@$vmids) {
            my ($ok, $msg);
            if ($use_nft)          { ($ok, $msg) = vm_rules_present_nft($vmid, $nft_text) }
            elsif ($use_iptables)  { ($ok, $msg) = vm_rules_present_iptables($vmid, $ipt_text) }
            else                   { ($ok, $msg) = (0, 'backend non determinabile') }

            $details{per_vmid}{"$vmid"} = {
                enforced => $ok ? JSON::PP::true : JSON::PP::false,
                detail   => $msg,
            };
            if (!$ok) {
                $level = $BLOCKED;
                push @reasons, "vmid $vmid: $msg";
            }
        }
        $details{backend_nft_rules} =
            nft_proxmox_present($nft_text) ? JSON::PP::true : JSON::PP::false;
    }

    # fail-closed: enforced solo se TUTTO dimostrato e nessun errore residuo
    if ($level eq $ENFORCED && !@reasons) {
        push @reasons, $configured_any
            ? 'ruleset PVE applicato e verificato'
            : 'servizi, moduli e ruleset PVE applicato';
    }

    my $enforced = ($level eq $ENFORCED) ? 1 : 0;
    return {
        firewall_status => $level,
        configured      => ($configured_any || $pvefw_enabled) ? JSON::PP::true : JSON::PP::false,
        enforced        => $enforced ? JSON::PP::true : JSON::PP::false,
        secure          => $enforced ? JSON::PP::true : JSON::PP::false,
        reason          => @reasons ? join('; ', @reasons) : undef,
        checked_at      => $checked_at,
        details         => \%details,
    };
}

# Sottoinsieme compatto per API/GUI: i sei campi richiesti.
sub security_state {
    my ($vmids) = @_;
    my $s = status($vmids);
    return { map { $_ => $s->{$_} } qw(firewall_status configured enforced
                                       secure reason checked_at) };
}

# VMID dei workload bound all'istanza (per la verifica per-guest).
sub vmids_for_instance {
    my ($store, $instance_name) = @_;
    my $wl = $store->{data}{workloads} // {};
    my @out;
    for my $v (keys %$wl) {
        my $b = $wl->{$v};
        next if ref $b ne 'HASH';
        next if ($b->{instance} // '') ne $instance_name;
        next if $b->{revoked};
        push @out, int($v) if $v =~ /^\d+$/;
    }
    return [ sort { $a <=> $b } @out ];
}

1;
