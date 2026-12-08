package PVE::RedisManager::Workloads;
# Integrazione workload PVE: ogni VM/CT autorizzato riceve identita' Redis,
# ACL individuali, pattern chiave, comandi, limiti e policy di rete.
#
# La GUI non inventa nulla: le VM/CT sono lette dall'API Proxmox (pvesh).
#
# Parita' funzionale con prm/workloads.py.
#
# SICUREZZA:
# - nello store resta SOLO l'hash SHA-256 della password ACL, mai il chiaro;
#   la password in chiaro esiste solo per la durata della chiamata;
# - least-privilege: preset rw/ro/pubsub oppure comandi ACL validati, mai
#   stringhe arbitrarie;
# - _set_workload e unset_workload sono transazionali: se l'applicazione
#   dell'ACL fallisce, ACL utente e binding vengono ripristinati.

use strict;
use warnings;
use JSON::PP ();

use PVE::RedisManager::Acl;
use PVE::RedisManager::Instances;
use PVE::RedisManager::FWStatus;

my $PVESH = '/usr/bin/pvesh';

# Preset di permessi least-privilege: ogni workload ha SOLO i comandi
# necessari, mai @admin/@dangerous. Niente '-@slow': in Redis 8 SET/GET
# risultano in @slow e verrebbero negati.
my %PERMS_PRESETS = (
    rw => '+@read +@write +ping +echo +select -@admin -@dangerous '
        . '-flushall -flushdb -keys -scan -save -bgsave -bgrewriteaof '
        . '-lastsave -shutdown -config -debug -monitor -client -command '
        . '-latency -slowlog -object -sort -wait -acl -script',
    ro => '+@read +ping +echo +select -@admin -@dangerous '
        . '-keys -scan -monitor -client -command -config -acl -latency '
        . '-slowlog -object -sort -wait -script -debug',
    pubsub => '+ping +echo +subscribe +psubscribe +unsubscribe +punsubscribe '
            . '+publish +pubsub +quit',
);

sub perms_default { return 'rw' }
sub perms_presets { return { %PERMS_PRESETS } }
sub pvesh_path { return $PVESH }

sub now {
    my @t = localtime();
    return sprintf('%04d-%02d-%02dT%02d:%02d:%02d',
                   $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
}

sub _err { die "$_[0]\n" }

sub _deep_copy {
    my ($v) = @_;
    return undef if !defined $v;
    return JSON::PP->new->decode(JSON::PP->new->canonical->encode($v));
}

# ---------------------------------------------------------------------------
# Permessi
# ---------------------------------------------------------------------------

# Solo token ACL ammessi: +cmd/-cmd/+@cat/-@cat (mai stringhe arbitrarie).
sub validate_commands {
    my ($commands) = @_;
    my $s = defined $commands ? "$commands" : '';
    my @tokens = grep { $_ ne '' } split(' ', $s);
    _err('commands vuoto: specificare un preset o dei comandi') if !@tokens;
    for my $tok (@tokens) {
        # Il segno + o - e' OBBLIGATORIO (come "[+-]@?[a-z][a-z0-9-]*" nel
        # riferimento): un token senza segno non e' una direttiva ACL valida.
        _err("token ACL non valido: '$tok'")
            if $tok !~ /^[+-]@?[a-z][a-z0-9-]*$/i;
    }
    return join(' ', @tokens);
}

# Determina la stringa comandi ACL da spec (perms preset o commands).
sub resolve_perms {
    my ($spec) = @_;
    $spec //= {};
    my $perms = $spec->{perms};
    my $commands = $spec->{commands};
    $perms = undef if defined $perms && $perms eq 'custom';

    return $PERMS_PRESETS{$perms} if defined $perms && exists $PERMS_PRESETS{$perms};

    _err("perms '$perms' non valido (rw|ro|pubsub|custom)")
        if defined $perms && $perms ne '';

    return $PERMS_PRESETS{ perms_default() } if !defined $commands;
    return validate_commands($commands);
}

# ---------------------------------------------------------------------------
# Risorse PVE
# ---------------------------------------------------------------------------

# Lettura delle risorse PVE.
#
# PERCHE' NON SI USA PIU' `pvesh`:
# pvesh e' un client CLI che apre un socket verso pveproxy e pretende di
# girare come root. L'API Redis invece viene eseguita DENTRO pveproxy, nei
# worker che girano come www-data: li' ogni invocazione falliva con
#   "pvesh fallito: please run as root"
# e la scheda Workload restava vuota.
#
# Le stesse informazioni sono disponibili in-process tramite i moduli Perl di
# PVE, che sono gia' caricati nel processo e non richiedono privilegi extra.
# In caso di indisponibilita' si ricade su pvesh (utile fuori da pveproxy).

# Elenco VM/CT letto direttamente da /etc/pve/.vmlist.
#
# PERCHE' QUESTO METODO
# --------------------
# L'API Redis gira DENTRO pveproxy, nei worker che girano come www-data.
# In quel contesto:
#   - `pvesh` fallisce ("please run as root"): e' un client CLI che pretende
#     privilegi di root, e la scheda Workload restava vuota (HTTP 400);
#   - PVE::Cluster::get_vmlist() restituisce 0 elementi, perche' si aspetta
#     l'ambiente IPC completo del nodo;
#   - PVE::DataCenterConfig::get_resource_list() non esiste in PVE 9.
#
# /etc/pve/.vmlist e' invece leggibile dal gruppo www-data (modo 0640
# root:www-data) ed e' il file che PVE stesso mantiene aggiornato: contiene
# per ogni guest l'id, il nodo e il tipo. E' quindi la fonte corretta e
# sufficiente per questa vista, senza privilegi aggiuntivi ne' nuove
# dipendenze.
sub _pve_cluster_resources {
    my $path = '/etc/pve/.vmlist';
    return undef if !-e $path || !-r $path;

    my $raw = eval {
        open(my $fh, '<', $path) or return undef;
        local $/ = undef;
        my $t = <$fh>;
        close($fh);
        $t;
    };
    return undef if !defined $raw || $raw eq '';

    my $data = eval { JSON::PP->new->decode($raw) };
    return undef if !$data || ref $data ne 'HASH';
    my $ids = $data->{ids};
    return undef if !$ids || ref $ids ne 'HASH';

    my @out;
    for my $vmid (sort { $a <=> $b } keys %$ids) {
        my $e = $ids->{$vmid};
        next if ref $e ne 'HASH';
        my $type = $e->{type} // '';
        next if $type ne 'qemu' && $type ne 'lxc';
        my $node = $e->{node} // '';
        push @out, {
            vmid   => $vmid + 0,
            node   => $node,
            type   => $type,
            name   => _guest_name($node, $type, $vmid),
            status => _guest_status($type, $vmid),
        };
    }
    return \@out;
}

# Nome del guest dal file di configurazione.
# qemu: "name: <stringa>";  lxc: "hostname: <stringa>".
# Entrambe le directory sono leggibili dal gruppo www-data, quindi la lettura
# funziona anche dentro pveproxy.
sub _guest_name {
    my ($node, $type, $vmid) = @_;
    return undef if !defined $vmid || $vmid !~ /\A\d+\z/;
    my $dir = ($type eq 'qemu') ? 'qemu-server' : 'lxc';
    for my $path ("/etc/pve/$dir/$vmid.conf",
                  "/etc/pve/nodes/$node/$dir/$vmid.conf") {
        next if !-f $path || !-r $path;
        my $raw = eval {
            open(my $fh, '<', $path) or return undef;
            local $/ = undef;
            my $t = <$fh>;
            close($fh);
            $t;
        };
        next if !defined $raw;
        for my $line (split(/\n/, $raw)) {
            if ($line =~ /\A(?:name|hostname)\s*:\s*(.+?)\s*\z/) {
                return $1;
            }
        }
    }
    return undef;
}

# Stato del guest letto dai cgroup (sempre leggibili, nessun privilegio).
#
# Si usa il filesystem dei cgroup perche' e' l'unica sorgente affidabile in
# questo contesto: i file .pid di /run/qemu-server sono 0600 root:root e il
# comando "qm"/"pct" non esiste come binario separato in PVE 9. I cgroup
# invece sono visibili a tutti:
#   VM  -> /sys/fs/cgroup/qemu.slice/<vmid>.scope
#   CT  -> /sys/fs/cgroup/lxc/<vmid>
sub _guest_status {
    my ($type, $vmid) = @_;
    return undef if !defined $vmid || $vmid !~ /\A\d+\z/;
    my @candidates = ($type eq 'qemu')
        ? ("/sys/fs/cgroup/qemu.slice/$vmid.scope")
        : ("/sys/fs/cgroup/lxc/$vmid");
    # fallback incrociato: il tipo dichiarato in .vmlist puo' non corrispondere
    push @candidates, "/sys/fs/cgroup/qemu.slice/$vmid.scope",
                      "/sys/fs/cgroup/lxc/$vmid";
    my %seen;
    for my $c (@candidates) {
        next if $seen{$c}++;
        return 'running' if -e $c;
    }
    return 'stopped';
}

sub _run_pvesh {
    my ($args, $timeout) = @_;
    $timeout = 15 if !defined $timeout;
    return (127, '', 'pvesh non disponibile') if !-e $PVESH;
    return PVE::RedisManager::Instances::_capture($PVESH, @$args,
                                                  { timeout => $timeout });
}

# Elenco VM/CT dal cluster PVE (API nativa, sola lettura).
sub pve_resources {
    # 1. via API in-process (funziona anche come www-data dentro pveproxy)
    my $inproc = _pve_cluster_resources();
    if (defined $inproc && ref $inproc eq 'ARRAY') {
        # solo VM (qemu) e container (lxc): le altre voci (storage, node)
        # non interessano ai workload.
        my @vms = grep {
            ref $_ eq 'HASH'
                && (($_->{type} // '') eq 'qemu' || ($_->{type} // '') eq 'lxc')
        } @$inproc;
        return \@vms;
    }

    # 2. ripiego: CLI pvesh (richiede root)
    _err('pvesh non disponibile (non e\' un nodo Proxmox?)') if !-e $PVESH;
    my ($rc, $out, $err) = _run_pvesh(
        [ 'get', '/cluster/resources', '--type', 'vm', '--output-format', 'json' ]);
    if ($rc != 0) {
        my $m = $err;
        $m =~ s/^\s+//; $m =~ s/\s+$//;
        _err("pvesh fallito: $m");
    }
    my $data = eval { JSON::PP->new->decode($out) };
    _err('pvesh: risposta non interpretabile') if !$data || ref $data ne 'ARRAY';
    return $data;
}

# B06: IP configurato della VM/CT da ipconfigN della config PVE.
sub guest_ip {
    my ($node, $vtype, $vmid) = @_;
    my ($rc, $out) = _run_pvesh(
        [ 'get', "/nodes/$node/$vtype/$vmid/config", '--output-format', 'json' ]);
    return undef if $rc != 0;
    my $cfg = eval { JSON::PP->new->decode($out) };
    return undef if !$cfg || ref $cfg ne 'HASH';
    for my $k (sort keys %$cfg) {
        next if index($k, 'ipconfig') != 0;
        for my $part (split(/,/, "$cfg->{$k}")) {
            next if index($part, 'ip=') != 0;
            my $ip = substr($part, index($part, '=') + 1);
            $ip =~ s{/.*$}{};
            $ip =~ s/^\s+//; $ip =~ s/\s+$//;
            return $ip if $ip ne '';
        }
    }
    return undef;
}

# Migra eventuali password legacy in chiaro all'hash SHA-256 (S03).
sub normalize_password {
    my ($p) = @_;
    $p = '' if !defined $p;
    return $p if $p =~ /^[0-9a-f]{64}$/;
    return undef if $p eq '';
    return PVE::RedisManager::Acl::acl_hash($p);
}

# ---------------------------------------------------------------------------
# Lettura binding
# ---------------------------------------------------------------------------

# Unisce risorse PVE e binding definiti nel manager.
sub list_workloads {
    my ($store, $enrich) = @_;
    $enrich = 1 if !defined $enrich;
    my $res = pve_resources();
    my $bindings = $store->{data}{workloads} // {};

    my @out;
    for my $r (@$res) {
        next if ref $r ne 'HASH' || !defined $r->{vmid};
        my $vmid = "$r->{vmid}";
        my $binding = $bindings->{$vmid};
        my $ip;
        if ($binding && $enrich) {
            $ip = eval { guest_ip($r->{node}, $r->{type}, $vmid) };
        }
        push @out, {
            vmid    => $r->{vmid},
            type    => $r->{type},
            name    => $r->{name},
            status  => $r->{status},
            node    => $r->{node},
            ip      => $ip,
            binding => $binding,
        };
    }
    return \@out;
}

sub get_workload {
    my ($store, $vmid) = @_;
    my $b = ($store->{data}{workloads} // {})->{"$vmid"};
    return $b;
}

# ---------------------------------------------------------------------------
# Scrittura binding
# ---------------------------------------------------------------------------

sub set_workload {
    my ($store, $vmid, $spec) = @_;
    return _set_workload($store, "$vmid", $spec);
}

sub _set_workload {
    my ($store, $vmid, $spec) = @_;
    $spec //= {};
    $store->{data}{workloads} //= {};
    my $bindings = $store->{data}{workloads};
    my $cur = $bindings->{$vmid} // {};

    my $inst_name = $spec->{instance};
    $inst_name = $cur->{instance} if !defined $inst_name || $inst_name eq '';
    _err("specificare l'istanza Redis di destinazione")
        if !defined $inst_name || $inst_name eq '';
    # valida l'esistenza dell'istanza
    PVE::RedisManager::Instances::get_instance($store, $inst_name);

    my $username = $spec->{username};
    $username = $cur->{username} if !defined $username || $username eq '';
    $username = "w$vmid" if !defined $username || $username eq '';

    # password ACL: la nuova (in chiaro dall'editor) viene hashata; se assente
    # si conserva l'hash esistente (o se ne genera una nuova)
    my ($hash_pw, $acl_pw);
    if (defined $spec->{password} && $spec->{password} ne '') {
        $hash_pw = PVE::RedisManager::Acl::acl_hash($spec->{password});
        $acl_pw  = $spec->{password};
    } elsif (defined $cur->{password} && $cur->{password} ne '') {
        $hash_pw = normalize_password($cur->{password});
    } else {
        my $plain = PVE::RedisManager::Acl::gen_password();
        $hash_pw = PVE::RedisManager::Acl::acl_hash($plain);
        $acl_pw  = $plain;
    }

    # least-privilege: il default per i NUOVI workload e' 'rw'.
    my ($commands, $perms);
    if (exists $spec->{perms} || exists $spec->{commands}) {
        $commands = resolve_perms($spec);
        $perms = defined $spec->{perms} ? $spec->{perms} : 'custom';
    } elsif (!defined $cur->{commands} || $cur->{commands} eq '') {
        $commands = resolve_perms({});
        $perms = perms_default();
    } else {
        $commands = $cur->{commands};
        $perms = defined $cur->{perms} ? $cur->{perms} : 'custom';
    }

    my $binding = {
        vmid     => $vmid,
        instance => $inst_name,
        username => $username,
        password => $hash_pw,
        keys     => (exists $spec->{keys} ? $spec->{keys}
                     : (exists $cur->{keys} ? $cur->{keys} : [ "app:$vmid:*" ])),
        channels => (exists $spec->{channels} ? $spec->{channels}
                     : (exists $cur->{channels} ? $cur->{channels} : [])),
        commands => $commands,
        perms    => $perms,
        comment  => (exists $spec->{comment} ? $spec->{comment}
                     : (exists $cur->{comment} ? $cur->{comment} : '')),
        net_policy => (exists $spec->{net_policy} ? $spec->{net_policy}
                       : (exists $cur->{net_policy} ? $cur->{net_policy} : 'allow')),
        revoked  => (exists $cur->{revoked} ? $cur->{revoked} : 0),
        updated  => now(),
    };

    my $old_binding = _deep_copy($bindings->{$vmid});
    my $inst_record = $store->{data}{instances}{$inst_name};
    my $old_acl_users = _deep_copy($inst_record->{acl_users} // []);

    my $ok = eval {
        my %acl_spec = (
            name     => $username,
            on       => $binding->{revoked} ? 0 : 1,
            keys     => $binding->{keys},
            channels => $binding->{channels},
            commands => $binding->{commands},
            comment  => "workload $vmid",
        );
        $acl_spec{password} = $acl_pw if defined $acl_pw && $acl_pw ne '';
        PVE::RedisManager::Acl::upsert_user($store, $inst_name, \%acl_spec);
        PVE::RedisManager::Acl::apply_acl($store, $inst_name);
        1;
    };

    if (!$ok) {
        my $e = $@;
        # rollback: ripristina ACL e binding
        $inst_record->{acl_users} = $old_acl_users;
        $store->save if $store->can('save');
        eval {
            PVE::RedisManager::Acl::write_acl_file($store, $inst_name);
            PVE::RedisManager::Acl::apply_acl($store, $inst_name);
        };
        if (!defined $old_binding) { delete $bindings->{$vmid} }
        else                       { $bindings->{$vmid} = $old_binding }
        $store->save if $store->can('save');
        $e =~ s/\s+$//;
        _err("binding non applicato: $e");
    }

    $bindings->{$vmid} = $binding;
    $store->save if $store->can('save');
    $store->log_event('info',
        "workload $vmid associato a '$inst_name' come utente ACL '$username'")
        if $store->can('log_event');
    return $binding;
}

sub unset_workload {
    my ($store, $vmid) = @_;
    $vmid = "$vmid";
    my $bindings = $store->{data}{workloads} // {};
    _err("nessun binding per VM/CT $vmid") if !exists $bindings->{$vmid};
    my $b = $bindings->{$vmid};

    my $inst_record = $store->{data}{instances}{ $b->{instance} };
    my $old_acl_users = $inst_record ? _deep_copy($inst_record->{acl_users} // []) : [];

    my $ok = eval {
        PVE::RedisManager::Acl::delete_user($store, $b->{instance}, $b->{username});
        PVE::RedisManager::Acl::apply_acl($store, $b->{instance});
        1;
    };
    if (!$ok) {
        my $e = $@;
        if ($inst_record) {
            $inst_record->{acl_users} = $old_acl_users;
            $store->save if $store->can('save');
            eval {
                PVE::RedisManager::Acl::write_acl_file($store, $b->{instance});
                PVE::RedisManager::Acl::apply_acl($store, $b->{instance});
            };
        }
        $e =~ s/\s+$//;
        _err("binding mantenuto: revoca ACL fallita: $e");
    }

    delete $bindings->{$vmid};
    $store->save if $store->can('save');
    $store->log_event('warning',
        "workload $vmid scollegato da '$b->{instance}'")
        if $store->can('log_event');
    return 1;
}

# Revoca immediata: utente ACL spento a caldo, binding conservato.
sub revoke_workload {
    my ($store, $vmid) = @_;
    $vmid = "$vmid";
    my $b = ($store->{data}{workloads} // {})->{$vmid};
    _err("nessun binding per VM/CT $vmid") if !$b;
    my $inst = $store->{data}{instances}{ $b->{instance} };
    _err("istanza '$b->{instance}' non trovata") if !$inst;

    for my $u (@{ $inst->{acl_users} // [] }) {
        if (defined $u->{name} && $u->{name} eq $b->{username}) {
            $u->{on} = 0;
            last;
        }
    }
    $b->{revoked} = 1;
    $store->save if $store->can('save');
    PVE::RedisManager::Acl::write_acl_file($store, $b->{instance});
    my $res = PVE::RedisManager::Acl::apply_acl($store, $b->{instance});
    $store->log_event('warning',
        "workload $vmid REVOCATO (utente '$b->{username}' spento su "
      . "'$b->{instance}')") if $store->can('log_event');

    return { revoked => JSON::PP::true, vmid => $vmid,
             username => $b->{username}, applied => $res };
}

# Ripristina un workload revocato (utente ACL riacceso a caldo).
sub restore_workload {
    my ($store, $vmid) = @_;
    $vmid = "$vmid";
    my $b = ($store->{data}{workloads} // {})->{$vmid};
    _err("nessun binding per VM/CT $vmid") if !$b;
    my $inst = $store->{data}{instances}{ $b->{instance} };
    _err("istanza '$b->{instance}' non trovata") if !$inst;

    for my $u (@{ $inst->{acl_users} // [] }) {
        if (defined $u->{name} && $u->{name} eq $b->{username}) {
            $u->{on} = 1;
            last;
        }
    }
    $b->{revoked} = 0;
    $store->save if $store->can('save');
    PVE::RedisManager::Acl::write_acl_file($store, $b->{instance});
    my $res = PVE::RedisManager::Acl::apply_acl($store, $b->{instance});
    $store->log_event('info', "workload $vmid ripristinato")
        if $store->can('log_event');

    return { restored => JSON::PP::true, vmid => $vmid, applied => $res };
}

# Genera una nuova password ACL per il workload e la applica a caldo.
sub rotate_workload_password {
    my ($store, $vmid) = @_;
    $vmid = "$vmid";
    my $b = ($store->{data}{workloads} // {})->{$vmid};
    _err("nessun binding per VM/CT $vmid") if !$b;
    my $inst = $store->{data}{instances}{ $b->{instance} };
    _err("istanza '$b->{instance}' non trovata") if !$inst;

    my $plain = PVE::RedisManager::Acl::gen_password();
    for my $u (@{ $inst->{acl_users} // [] }) {
        if (defined $u->{name} && $u->{name} eq $b->{username}) {
            $u->{password} = PVE::RedisManager::Acl::acl_hash($plain);
            $u->{nopass} = 0;
            last;
        }
    }
    $b->{password} = PVE::RedisManager::Acl::acl_hash($plain);
    $store->save if $store->can('save');
    PVE::RedisManager::Acl::write_acl_file($store, $b->{instance});
    my $res = PVE::RedisManager::Acl::apply_acl($store, $b->{instance});
    $store->log_event('warning', "workload $vmid: password ruotata")
        if $store->can('log_event');

    # la password in chiaro esiste solo per questa risposta
    return { rotated => JSON::PP::true, vmid => $vmid,
             username => $b->{username}, password => $plain, applied => $res };
}

# Stato completo del workload: binding, ACL effettivi, connessioni e stato di
# enforcement del firewall (fail-closed).
sub workload_status {
    my ($store, $vmid) = @_;
    $vmid = "$vmid";
    my $b = ($store->{data}{workloads} // {})->{$vmid};
    _err("nessun binding per VM/CT $vmid") if !$b;
    my $inst = $store->{data}{instances}{ $b->{instance} };
    _err("istanza '$b->{instance}' non trovata") if !$inst;

    my ($host, $port) = PVE::RedisManager::Instances::guest_endpoint($inst);
    my $conns = eval { PVE::RedisManager::Instances::connections($store, $b->{instance}) } // {};
    my $security = PVE::RedisManager::FWStatus::security_state([ $vmid ]);

    my $by_user = $conns->{by_user} // {};
    return {
        vmid          => $vmid,
        username      => $b->{username},
        instance      => $b->{instance},
        revoked       => $b->{revoked} ? JSON::PP::true : JSON::PP::false,
        perms         => (defined $b->{perms} ? $b->{perms} : 'custom'),
        keys          => $b->{keys} // [],
        channels      => $b->{channels} // [],
        commands      => $b->{commands},
        net_policy    => $b->{net_policy},
        endpoint      => { host => $host, port => defined $port ? int($port) : 0 },
        connections   => $by_user->{ $b->{username} } // 0,
        instance_connections   => $conns->{total},
        rejected_connections   => $conns->{rejected_connections},
        updated => $b->{updated},
        %$security,
    };
}

# Test TCP REALE verso l'endpoint Redis dal workload stesso.
# Fail-closed: se il firewall e' BLOCKED, secure resta falso anche quando il
# TCP risponde, cosi' una connessione raggiungibile grazie a un firewall non
# applicato non viene mai dichiarata protetta.
sub check_connectivity {
    my ($store, $vmid, $timeout) = @_;
    $vmid = "$vmid";
    $timeout = 4 if !defined $timeout;

    my $b = ($store->{data}{workloads} // {})->{$vmid};
    _err("nessun binding per VM/CT $vmid") if !$b;
    my $inst = $store->{data}{instances}{ $b->{instance} };
    _err("istanza '$b->{instance}' non trovata") if !$inst;

    my ($host, $port) = PVE::RedisManager::Instances::guest_endpoint($inst);
    if (!defined $host || $host eq '') {
        _err("istanza '$b->{instance}': nessun bind guest "
           . "(guest_bind assente e bind loopback)");
    }

    my $security = PVE::RedisManager::FWStatus::security_state([ int($vmid) ]);
    if ($b->{revoked}) {
        return { reachable => JSON::PP::false, method => 'skipped',
                 detail => 'workload revocato (ACL off)', %$security };
    }

    my ($rtype, $node);
    for my $r (@{ pve_resources() }) {
        next if !defined $r->{vmid} || "$r->{vmid}" ne $vmid;
        ($rtype, $node) = ($r->{type}, $r->{node});
        last;
    }
    _err("VM/CT $vmid non trovata nel cluster") if !defined $rtype;

    my $t = int($timeout);
    my $check = "timeout $t bash -c 'exec 3<>/dev/tcp/$host/$port' 2>/dev/null";

    if ($rtype eq 'lxc') {
        my ($rc, undef, $err) = PVE::RedisManager::Instances::_capture(
            'pct', 'exec', $vmid, '--', 'bash', '-c',
            "timeout $t bash -c \"exec 3<>/dev/tcp/$host/$port\" 2>/dev/null",
            { timeout => $timeout + 10 });
        my $detail = $err // '';
        $detail =~ s/^\s+//; $detail =~ s/\s+$//;
        $detail = length($detail) > 200 ? substr($detail, -200) : $detail;
        return { reachable => $rc == 0 ? JSON::PP::true : JSON::PP::false,
                 method => 'pct exec', host => $host, port => int($port),
                 detail => $detail eq '' ? undef : $detail, %$security };
    }

    # QEMU: richiede qemu-guest-agent
    my ($rc, $out, $err) = PVE::RedisManager::Instances::_capture(
        'qm', 'guest', 'exec', $vmid, '--', 'bash', '-c', $check,
        { timeout => $timeout + 15 });
    if ($rc != 0) {
        return { reachable => undef, method => 'qm guest exec',
                 detail => 'guest agent non disponibile nella VM',
                 host => $host, port => int($port), %$security };
    }
    my $data = eval { JSON::PP->new->decode($out) };
    if (!$data || ref $data ne 'HASH') {
        return { reachable => undef, method => 'qm guest exec',
                 detail => 'risposta guest exec non interpretabile',
                 host => $host, port => int($port), %$security };
    }
    my $exited = $data->{exited};
    $exited = (($data->{exitcode} // 0) == 0 ? 1 : 0) if !defined $exited;
    my $d = defined $data->{'err-data'} ? "$data->{'err-data'}" : '';
    $d =~ s/^\s+//; $d =~ s/\s+$//;
    $d = length($d) > 200 ? substr($d, -200) : $d;
    return { reachable => $exited ? JSON::PP::true : JSON::PP::false,
             method => 'qm guest exec', host => $host, port => int($port),
             detail => $d eq '' ? undef : $d, %$security };
}

# Rigenera gli ACL di tutte le istanze dai binding workload correnti.
sub regenerate_workload_acls {
    my ($store) = @_;
    my $bindings = $store->{data}{workloads} // {};
    my %per_instance;
    for my $vmid (keys %$bindings) {
        my $b = $bindings->{$vmid};
        next if ref $b ne 'HASH' || !defined $b->{instance};
        push @{ $per_instance{ $b->{instance} } }, $b;
    }

    my @results;
    for my $inst_name (sort keys %per_instance) {
        my $inst = $store->{data}{instances}{$inst_name};
        next if !$inst;
        my $binds = $per_instance{$inst_name};
        my %managed = map { $_->{username} => 1 } @$binds;

        my @users = grep { !$managed{ $_->{name} // '' } }
                    @{ $inst->{acl_users} // [] };
        for my $b (@$binds) {
            push @users, {
                name     => $b->{username},
                on       => 1,
                password => normalize_password($b->{password}),
                keys     => $b->{keys},
                channels => $b->{channels},
                commands => $b->{commands},
                comment  => "workload $b->{vmid}",
            };
        }
        $inst->{acl_users} = \@users;
        $store->save if $store->can('save');
        PVE::RedisManager::Acl::write_acl_file($store, $inst_name);
        my $res = PVE::RedisManager::Acl::apply_acl($store, $inst_name);
        push @results, { instance => $inst_name, %{ $res // {} } };
    }
    return \@results;
}

# ---------------------------------------------------------------------------
# Policy di rete
# ---------------------------------------------------------------------------

# Policy di rete pianificata: due regole per guest (output e input) verso
# l'endpoint guest reale (mai 127.0.0.1). Nessun effetto finche' non applicata.
sub plan_network_policy {
    my ($store) = @_;
    my @out;
    for my $r (@{ pve_resources() }) {
        next if ref $r ne 'HASH' || !defined $r->{vmid};
        my $vmid = "$r->{vmid}";
        my $b = get_workload($store, $vmid);
        next if !$b;
        my $inst = PVE::RedisManager::Instances::get_instance($store, $b->{instance});
        my ($host, $port) = PVE::RedisManager::Instances::guest_endpoint($inst);
        $host = $inst->{bind} if !defined $host || $host eq '';

        push @out, {
            vmid     => $r->{vmid},
            node     => $r->{node},
            type     => $r->{type},
            name     => $r->{name},
            host     => $host,
            port     => int($port // 0),
            instance => $b->{instance},
            username => $b->{username},
            revoked  => $b->{revoked} ? JSON::PP::true : JSON::PP::false,
            rules    => [
                { type => 'out', action => 'ACCEPT', proto => 'tcp',
                  dport => int($port // 0), dest => $host, direction => 'out',
                  comment => "Redis $b->{instance} per workload $vmid (out)" },
                { type => 'in', action => 'ACCEPT', proto => 'tcp',
                  sport => int($port // 0), source => $host, direction => 'in',
                  comment => "Redis $b->{instance} per workload $vmid (in)" },
            ],
            applied => JSON::PP::false,
        };
    }
    return \@out;
}

# Firewall PVE abilitato per la risorsa? (pvesh, sola lettura)
sub fw_enabled {
    my ($node, $rtype, $vmid) = @_;
    my ($rc, $out) = _run_pvesh(
        [ 'get', "/nodes/$node/$rtype/$vmid/firewall/options",
          '--output-format', 'json' ]);
    return undef if $rc != 0;
    my $d = eval { JSON::PP->new->decode($out) };
    return undef if !$d || ref $d ne 'HASH';
    return (int($d->{enable} // 0) == 1) ? 1 : 0;
}

# Equivalenza semantica di una regola firewall PVE: proto assente tollerato
# (wildcard); type (in/out) confrontato se presente.
sub rule_equivalent {
    my ($x, $rule) = @_;
    # ATTENZIONE: scrivere "$h->{k}" // '' interpola PRIMA del //, quindi un
    # campo assente genera un warning "uninitialized". _s() evita il problema.
    my $dport = _s($x->{dport}) eq _s($rule->{dport}) ? 1 : 0;
    my $sport = _s($x->{sport}) eq _s($rule->{sport}) ? 1 : 0;
    my $dest  = _trim(_s($x->{dest}))   eq _trim(_s($rule->{dest}))   ? 1 : 0;
    my $src   = _trim(_s($x->{source})) eq _trim(_s($rule->{source})) ? 1 : 0;
    my $x_proto = lc(_s($x->{proto}));
    # proto assente = wildcard (come nel riferimento)
    my $proto_ok = ($x_proto eq '' || $x_proto eq 'tcp') ? 1 : 0;
    my $typ = (!defined $rule->{type} || $rule->{type} eq ''
               || _s($x->{type}) eq _s($rule->{type})) ? 1 : 0;
    my $action_ok = uc(_s($x->{action})) eq 'ACCEPT' ? 1 : 0;

    return ($action_ok && $proto_ok && $dport && $sport && $dest && $src && $typ)
           ? 1 : 0;
}

# Converte in stringa senza warning sui valori assenti.
sub _s {
    my ($v) = @_;
    return defined $v ? "$v" : '';
}

sub _trim {
    my ($s) = @_;
    $s = '' if !defined $s;
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;
    return $s;
}

# Applica le regole firewall PVE pianificate (in+out, dest guest_bind).
# Solo risorse con firewall abilitato; idempotente; verifica post-creazione.
#
# ATTENZIONE: questa funzione CREA regole firewall tramite pvesh. E' protetta
# dalla guardia di sola lettura: con PRM_READONLY=1 o PRM_TEST_MODE=1 non fa
# nulla e muore. Non eseguirla mai durante i test.
sub apply_network_policy {
    my ($store) = @_;
    PVE::RedisManager::Instances::_guard_mutation('apply_network_policy');

    my $plan = plan_network_policy($store);
    my @failures;

    for my $entry (@$plan) {
        if ($entry->{revoked}) {
            $entry->{applied} = JSON::PP::false;
            $entry->{reason}  = 'workload revocato';
            next;
        }
        my $rules = $entry->{rules};
        if ((!$rules || !@$rules) && defined $entry->{dport}) {
            $rules = [ { type => 'out', action => 'ACCEPT', proto => 'tcp',
                         dport => $entry->{dport}, dest => $entry->{dest},
                         comment => ($entry->{comment} // ''),
                         direction => 'out' } ];
        }
        if (!$rules || !@$rules) {
            $entry->{applied} = JSON::PP::false;
            $entry->{reason}  = 'nessuna regola pianificata';
            next;
        }

        my $enabled = fw_enabled($entry->{node}, $entry->{type}, $entry->{vmid});
        if (!$enabled) {
            $entry->{applied} = JSON::PP::false;
            $entry->{reason}  = 'firewall PVE disabilitato sulla risorsa';
            next;
        }

        my $rule_path = "/nodes/$entry->{node}/$entry->{type}/$entry->{vmid}"
                      . "/firewall/rules";
        my ($rc, $out) = _run_pvesh([ 'get', $rule_path, '--output-format', 'json' ]);
        my $existing = [];
        if ($rc == 0) {
            my $d = eval { JSON::PP->new->decode($out) };
            $existing = $d if $d && ref $d eq 'ARRAY';
        }

        my $ok_all = 1;
        for my $rule (@$rules) {
            my $already = 0;
            for my $x (@$existing) {
                next if ref $x ne 'HASH';
                if (rule_equivalent($x, $rule)) { $already = 1; last }
            }
            next if $already;

            my @args = ( '--action', 'ACCEPT', '--proto', 'tcp',
                         '--type', $rule->{type},
                         '--comment', $rule->{comment} );
            if (defined $rule->{dport}) {
                push @args, '--dport', "$rule->{dport}", '--dest', $rule->{dest};
            } else {
                push @args, '--sport', "$rule->{sport}",
                            '--source', $rule->{source};
            }

            my ($rrc, $rout, $rerr) =
                _run_pvesh([ 'create', $rule_path, @args ]);
            if ($rrc != 0) {
                my $m = _trim($rerr) ne '' ? _trim($rerr) : _trim($rout);
                push @{ $entry->{errors} //= [] }, "$rule->{direction}: $m";
                $ok_all = 0;
                next;
            }

            # verifica della regola appena creata
            my ($crc, $cout) =
                _run_pvesh([ 'get', $rule_path, '--output-format', 'json' ]);
            my $after = [];
            if ($crc == 0) {
                my $d = eval { JSON::PP->new->decode($cout) };
                $after = $d if $d && ref $d eq 'ARRAY';
            }
            my $found = 0;
            for my $x (@$after) {
                next if ref $x ne 'HASH';
                if (rule_equivalent($x, $rule)) { $found = 1; last }
            }
            if (!$found) {
                push @{ $entry->{errors} //= [] },
                    "$rule->{direction}: regola non verificabile dopo la creazione";
                $ok_all = 0;
            }
        }

        $entry->{configured} = $ok_all ? JSON::PP::true : JSON::PP::false;
        $entry->{applied}    = $ok_all ? JSON::PP::true : JSON::PP::false;
        push @failures, $entry if !$ok_all;
    }

    # FAIL-CLOSED: "applied" (accettata da pvesh) NON significa "enforced".
    my @applied_ids;
    for my $e (@$plan) {
        next if !$e->{applied} || $e->{applied} eq '0';
        next if !defined $e->{vmid} || "$e->{vmid}" !~ /^\d+$/;
        push @applied_ids, int($e->{vmid});
    }

    my $checked;
    if (@applied_ids) {
        $checked = eval { PVE::RedisManager::FWStatus::security_state(\@applied_ids) };
        if (!$checked) {
            my $ex = $@;
            $ex =~ s/\s+$//;
            $checked = {
                firewall_status => PVE::RedisManager::FWStatus::blocked_state(),
                configured => JSON::PP::true, enforced => JSON::PP::false,
                secure => JSON::PP::false,
                reason => "verifica enforcement fallita: $ex",
                checked_at => now(),
            };
        }
    } else {
        $checked = {
            firewall_status => PVE::RedisManager::FWStatus::blocked_state(),
            configured => JSON::PP::true, enforced => JSON::PP::false,
            secure => JSON::PP::false,
            reason => 'nessuna regola applicata da verificare',
            checked_at => now(),
        };
    }

    for my $entry (@$plan) {
        $entry->{firewall_status} = $checked->{firewall_status};
        my $enf = ($entry->{applied} && $checked->{enforced} && $checked->{secure})
                  ? 1 : 0;
        $entry->{enforced} = $enf ? JSON::PP::true : JSON::PP::false;
        $entry->{secure}   = $enf ? JSON::PP::true : JSON::PP::false;
        if ($entry->{applied} && !$enf) {
            $entry->{reason} = 'regole accettate da PVE ma non applicate/'
                             . 'verificate nel ruleset: '
                             . ($checked->{reason} // '');
        }
    }

    if (@failures) {
        my $msg = join('; ', map {
            my $e = $_;
            my $errs = ref $e->{errors} eq 'ARRAY' ? join(',', @{ $e->{errors} }) : '?';
            "$e->{vmid}: $errs";
        } @failures);
        _err("applicazione firewall parziale o fallita: $msg");
    }

    return $plan;
}

1;
