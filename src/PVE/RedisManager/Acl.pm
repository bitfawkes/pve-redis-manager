package PVE::RedisManager::Acl;

# Gestione ACL Redis per istanza: utenti, pattern, selettori, applicazione a
# caldo. Porting 1:1 di prm/acl.py (parte pura + I/O).
#
# Il manager è sorgente di verità: genera il file users.acl dell'istanza e lo
# applica con ACL LOAD (modifica a caldo, senza riavvio).
#
# P0 sicurezza:
#  - l'utente 'default' NON è mai nopass: è protetto dalla password
#    dell'istanza (requirepass), con hash coerente in default_password_hash;
#  - 'default' non è modificabile dagli endpoint utenti;
#  - gli utenti applicativi hanno i privilegi minimi definiti dal workload.

use strict;
use utf8;
use warnings;

use Digest::SHA qw(sha256_hex);
use POSIX qw(strftime);

use PVE::RedisManager::Lock;
use PVE::RedisManager::Store;

# ---------------------------------------------------------------------------
# Funzioni pure
# ---------------------------------------------------------------------------

sub acl_hash {
    my ($password) = @_;
    return sha256_hex(defined $password ? "$password" : '');
}

# Password casuale: 16 byte -> 32 caratteri esadecimali.
sub gen_password {
    my $bytes = '';
    if (open(my $fh, '<', '/dev/urandom')) {
        binmode($fh);
        my $n = read($fh, $bytes, 16);
        close($fh);
        die "lettura /dev/urandom incompleta\n" if !defined $n || $n != 16;
    } else {
        die "impossibile leggere /dev/urandom: $!\n";
    }
    return unpack('H*', $bytes);
}

sub _now {
    return strftime('%Y-%m-%dT%H:%M:%S', localtime());
}

# Riga ACL di un utente. major = versione principale di Redis.
sub render_user_line {
    my ($u, $major) = @_;
    $major = 8 if !defined $major;

    # DIFESA IN PROFONDITA' CONTRO L'INIEZIONE DI RIGHE ACL
    # ----------------------------------------------------
    # Ogni valore finisce in una riga di users.acl separata da spazi. Un
    # valore che contiene un a capo crea una riga NUOVA, quindi una direttiva
    # ACL arbitraria non voluta:
    #   name => "u2\nuser evil on nopass ~* +@all"   =>  utente 'evil' senza
    #                                                    password e con pieno
    #                                                    accesso
    #   channels => ['* +@all ~*']                   =>  +@all iniettato
    # Il percorso e' input utente (PUT /instances/{name}/acl/users/{username}
    # e il campo channels/commands/keys). La validazione a monte in
    # upsert_user non copriva gli a capo ne' i campi channels/keys.
    my $check = sub {
        my ($what, $v, $re, $human) = @_;
        return if !defined $v;
        return if "$v" =~ $re;
        (my $shown = "$v") =~ s/([^\x20-\x7e])/sprintf("\\x%02x",ord($1))/ge;
        die "$what non valido ($human): [$shown]\n";
    };

    # Nome utente: identificativo semplice, mai spazi (delimitano i campi).
    $check->('nome utente', $u->{name}, qr/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z/,
             'ammessi lettere, cifre, _ . -');

    my @parts = ('user', $u->{name}, 'reset');

    push @parts, ($u->{on} // 1) ? 'on' : 'off';

    if ($u->{nopass} || !defined $u->{password} || $u->{password} eq '') {
        push @parts, 'nopass';
    } else {
        my $pw = $u->{password};
        # migrazione: eventuali password legacy in chiaro diventano hash
        $pw = acl_hash($pw) if $pw !~ /^[0-9a-f]{64}$/;
        # hash SHA-256 nello store (S03). Redis 8: prefisso '#'
        # (verificato empiricamente con ACL LOAD e avvio); Redis <8: '>' + hash.
        push @parts, ($major >= 8 ? '#' : '>') . $pw;
    }

    for my $k (@{ $u->{keys} // [] }) {
        next if !defined $k || $k eq '';
        # I pattern di chiave ammettono '~' (gestito sotto) e glob Redis
        # (* ? [ ]), ma MAI spazi o a capo: sono i separatori dei campi.
        $check->('pattern di chiave', $k, qr/\A[^\s]+\z/, 'niente spazi');
        push @parts, "~$k";
    }
    for my $c (@{ $u->{channels} // [] }) {
        next if !defined $c || $c eq '';
        # Stessa regola: uno spazio in un canale permetterebbe di aggiungere
        # token arbitrari alla riga ACL (es. '+@all').
        $check->('pattern di canale', $c, qr/\A[^\s]+\z/, 'niente spazi');
        push @parts, "&$c";
    }

    my $cmds = $u->{commands};
    $cmds = '+@all' if !defined $cmds || $cmds eq '';
    # I comandi sono gia' token separati da spazio; si rifiutano a capo e
    # caratteri di controllo (uno spazio qui e' legittimo: e' il separatore).
    if ("$cmds" =~ /[\r\n]/ || "$cmds" =~ /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/) {
        die "elenco comandi ACL non valido: contiene un a capo o un "
          . "carattere di controllo\n";
    }
    # ATTENZIONE: split ' ' e non split /\s+/ sull'argomento. In Perl il
    # primo argomento di split e' un PATTERN: "+@read" verrebbe interpretato
    # come regex ("+@" = quantificatore + letterale), perdendo i comandi.
    push @parts, grep { $_ ne '' } split(' ', $cmds);

    for my $sel (@{ $u->{selectors} // [] }) {
        my $grp = '(';
        my @g;
        for my $k (@{ $sel->{keys} // [] }) {
            next if !defined $k || $k eq '';
            $check->('pattern di chiave (selettore)', $k, qr/\A[^\s]+\z/,
                     'niente spazi');
            push @g, "~$k";
        }
        for my $c (@{ $sel->{channels} // [] }) {
            next if !defined $c || $c eq '';
            $check->('pattern di canale (selettore)', $c, qr/\A[^\s]+\z/,
                     'niente spazi');
            push @g, "&$c";
        }
        my $sc = $sel->{commands};
        $sc = '+@all' if !defined $sc || $sc eq '';
        if ("$sc" =~ /[\r\n]/ || "$sc" =~ /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/) {
            die "elenco comandi di un selettore ACL non valido: contiene un "
              . "a capo o un carattere di controllo\n";
        }
        push @g, grep { $_ ne '' } split(' ', $sc);
        $grp .= join('', @g) . ')';
        push @parts, $grp;
    }

    return join(' ', @parts);
}

# Riga del file users.acl per l'utente default.
# Parita' con prm/instances.py::_default_acl_line: la riga MINIMA non e'
# accettabile, l'utente default e' l'identita' amministrativa dell'istanza e
# deve essere protetto dalla password (coerente con requirepass). Se l'hash
# manca si solleva un errore: non si ripiega su 'nopass'.
sub default_acl_line {
    my ($inst) = @_;
    my $h = $inst->{default_password_hash};
    if (!defined $h || $h eq '') {
        my $n = defined $inst->{name} ? $inst->{name} : '';
        die "istanza '$n': hash password default assente; eseguire la "
          . "migrazione di autenticazione (prm instance auth-migrate)\n";
    }
    return "user default on #$h ~* &* +" . '@all';
}

# Genera il contenuto del file users.acl.
sub render_acl {
    my ($inst, $users) = @_;
    $users = $inst->{acl_users} // [] if !defined $users;

    my $major = 8;
    if (defined $inst->{version} && $inst->{version} =~ /^(\d+)/) {
        $major = $1 + 0;
    }

    my @lines;
    # La riga di default e' fornita dal chiamante (dipende da requirepass);
    # altrimenti la si calcola come fa il Python, che esige l'hash.
    if (my $dl = $inst->{_default_acl_line}) {
        push @lines, $dl;
    } else {
        push @lines, default_acl_line($inst);
    }

    push @lines, render_user_line($_, $major) for @$users;
    return join("\n", @lines) . "\n";
}

# ---------------------------------------------------------------------------
# Operazioni sugli utenti ACL memorizzati nello store dell'istanza
# ---------------------------------------------------------------------------
# Parita' con prm/acl.py: stesse regole di validazione, stessi messaggi,
# stessa protezione dell'utente 'default', stessa registrazione eventi.

sub list_users {
    my ($store, $name) = @_;
    my $inst = $store->{data}{instances}{$name}
        or die "istanza '$name' non trovata\n";
    return [ @{ $inst->{acl_users} // [] } ];
}

sub get_user {
    my ($store, $name, $username) = @_;
    for my $u (@{ list_users($store, $name) }) {
        return $u if defined $u->{name} && $u->{name} eq $username;
    }
    die "utente ACL '$username' non trovato nell'istanza '$name'\n";
}

sub upsert_user {
    my ($store, $name, $spec) = @_;

    my $username = $spec->{name} // '';
    $username =~ s/^\s+//;
    $username =~ s/\s+$//;

    if ($username eq 'default') {
        die "l'utente 'default' non e' modificabile: usare la rotazione "
          . "requirepass (Configurazione)\n";
    }
    # La regex copre anche gli a capo: la versione precedente controllava
    # solo ' ' e '\t', quindi un nome come "u2\nuser evil on nopass ~* +@all"
    # passava la validazione e finiva in una riga ACL separata.
    if ($username !~ /\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z/) {
        die "nome utente ACL non valido: ammessi lettere, cifre, '_', '.' "
          . "e '-', da 1 a 64 caratteri, senza spazi ne' a capo\n";
    }

    my $inst = $store->{data}{instances}{$name}
        or die "istanza '$name' non trovata\n";

    my @users = @{ $inst->{acl_users} // [] };
    my ($cur) = grep { defined $_->{name} && $_->{name} eq $username } @users;

    if (!$cur) {
        $cur = { name => $username, created => _now() };
        push @users, $cur;
    }

    for my $k (qw(on nopass keys channels commands selectors comment)) {
        $cur->{$k} = $spec->{$k} if exists $spec->{$k};
    }

    # La password non viene MAI memorizzata in chiaro: solo l'hash SHA-256
    # esadecimale, lo stesso scritto in users.acl.
    if (defined $spec->{password} && $spec->{password} ne '') {
        $cur->{password} = acl_hash($spec->{password});
        $cur->{nopass} = 0;
    }
    if ($spec->{nopass}) {
        $cur->{password} = undef;
    }

    $inst->{acl_users} = \@users;
    $store->log_event('info',
        "istanza '$name': utente ACL '$username' aggiornato");

    return $cur;
}

sub delete_user {
    my ($store, $name, $username) = @_;

    if ($username eq 'default') {
        die "l'utente 'default' non e' eliminabile (protetto da requirepass)\n";
    }

    my $inst = $store->{data}{instances}{$name}
        or die "istanza '$name' non trovata\n";

    $inst->{acl_users} = [
        grep { !(defined $_->{name} && $_->{name} eq $username) }
        @{ $inst->{acl_users} // [] }
    ];

    $store->log_event('warning',
        "istanza '$name': utente ACL '$username' rimosso");
    return 1;
}

sub write_acl_file {
    my ($store, $name) = @_;
    my $inst = $store->{data}{instances}{$name}
        or die "istanza '$name' non trovata\n";
    my $path = $inst->{acl_path}
        or die "istanza '$name' senza acl_path\n";
    my $major = $inst->{redis_major} // 8;
    require PVE::RedisManager::Paths;
    my $dir = $path; $dir =~ s{/[^/]+$}{};
    PVE::RedisManager::Paths::make_path($dir) if $dir && !-d $dir;
    my $content = render_acl($inst, $inst->{acl_users});
    open(my $fh, '>', $path) or die "impossibile scrivere $path: $!\n";
    print $fh $content;
    close($fh);
    # Il file contiene le credenziali ACL: resta 0640 root:rds-<istanza>.
    # Va pero' concesso in LETTURA a www-data, perche' la scheda ACL della
    # WebGUI e' servita dall'API che gira nei worker di pveproxy (www-data).
    #
    # Il CHOWN del gruppo e' indispensabile: Redis gira come rds-<istanza>
    # e apre users.acl con aclfile; con il gruppo a root il servizio non
    # ripartirebbe dopo il primo aggiornamento ACL.
    PVE::RedisManager::Instances::_fix_conf_ownership(
        $path, $inst->{system_user});
    chmod(0640, $path);
    PVE::RedisManager::Instances::_grant_wwwdata_read($path);
    return { path => $path, bytes => length($content) };
}

# ---------------------------------------------------------------------------
# Applicazione a caldo e ispezione dell'istanza attiva
# ---------------------------------------------------------------------------
# La password NON viene mai passata negli argv: si usa REDISCLI_AUTH
# nell'ambiente del processo figlio (parita' con prm/acl.py, regola S04).
# Esecuzione senza shell: pipe esplicite, nessuna interpolazione di comandi.

# Esegue "redis-cli -p PORT @args" e restituisce (rc, stdout, stderr).
# La password si legge dal file di configurazione dell'istanza (requirepass),
# esattamente come prm/instances.py::_instance_password.
sub _instance_password {
    my ($inst) = @_;
    return undef if !defined $inst->{conf_path} || $inst->{conf_path} eq '';
    require PVE::RedisManager::RedisConf;
    my $conf = eval { PVE::RedisManager::RedisConf->load($inst->{conf_path}) };
    return undef if !$conf;
    my $pw = $conf->get('requirepass');
    return (defined $pw && !ref $pw) ? $pw : undef;
}

# Esegue "redis-cli -p PORT @args" e restituisce (rc, stdout, stderr).
#
# La password NON passa mai negli argv: viene consegnata al solo processo
# figlio tramite REDISCLI_AUTH (regola S04). L'esecuzione e' delegata a
# PVE::RedisManager::Instances::_capture, che usa select() su stdout e stderr
# e quindi non va in deadlock quando una delle due pipe si riempie.
sub _redis_cli {
    my ($inst, $args) = @_;
    my $port = $inst->{port} or die "istanza senza porta\n";
    my $pw = _instance_password($inst);

    require PVE::RedisManager::Instances;
    my %env = (REDISCLI_AUTH => (defined $pw ? $pw : undef));

    my ($rc, $out, $err) =
        PVE::RedisManager::Instances::_capture(
            'redis-cli', '-p', $port, @$args, { env => \%env, timeout => 10 });

    $out = '' if !defined $out;
    $err = '' if !defined $err;
    chomp $out;
    chomp $err;
    return ($rc, $out, $err);
}

sub apply_acl {
    my ($store, $name) = @_;
    my $inst = $store->{data}{instances}{$name}
        or die "istanza '$name' non trovata\n";

    my $written = write_acl_file($store, $name);

    my $active = defined $inst->{active} ? $inst->{active} : 1;
    if (!$active) {
        $store->log_event('info',
            "istanza '$name': ACL scritti su disco (istanza non attiva)");
        return { applied => 'file_only' };
    }

    my ($rc, $out, $err) = _redis_cli($inst, ['ACL', 'LOAD']);
    if ($rc != 0) {
        my $msg = $err ne '' ? $err : $out;
        die "ACL LOAD fallito: $msg\n";
    }

    $store->log_event('info',
        "istanza '$name': ACL applicati a caldo (ACL LOAD)");
    return { applied => 'live', path => $written->{path} };
}

sub effective_users {
    my ($store, $name) = @_;
    my $inst = $store->{data}{instances}{$name}
        or die "istanza '$name' non trovata\n";

    my ($rc, $out) = _redis_cli($inst, ['ACL', 'LIST']);
    return [] if $rc != 0;

    my @res;
    for my $line (split(/\n/, $out)) {
        my @parts = split(' ', $line);
        next if scalar(@parts) < 2;
        push @res, {
            name   => $parts[1],
            status => (scalar(@parts) > 2 ? $parts[2] : 'on'),
        };
    }
    return \@res;
}

sub acl_log {
    my ($store, $name, $count) = @_;
    $count = 20 if !defined $count;
    my $inst = $store->{data}{instances}{$name}
        or die "istanza '$name' non trovata\n";

    my ($rc, $out, $err) = _redis_cli($inst, ['ACL', 'LOG', int($count)]);
    if ($rc != 0) {
        my $msg = $err ne '' ? $err : $out;
        die "ACL LOG fallito: $msg\n";
    }

    my @entries;
    for my $line (split(/\n/, $out)) {
        my %entry;
        for my $tok (split(' ', $line)) {
            next if index($tok, '=') < 0;
            my ($k, $v) = split(/=/, $tok, 2);
            $k =~ s/^\s+//; $k =~ s/\s+$//;
            $v =~ s/^\s+//; $v =~ s/\s+$//;
            $entry{$k} = $v;
        }
        push @entries, \%entry if %entry;
    }
    return { instance => $name, entries => \@entries };
}

1;
