package PVE::RedisManager::Validate;

# Validazione configurazioni Redis: sintassi, capacità, valori, boot test, OS.
# Porting 1:1 di prm/validate.py.
#
# La pipeline produce errori (bloccanti) e warning (segnalazioni non
# distruttive). Le direttive non catalogate NON sono un errore: vengono
# preservate e segnalate.

use strict;
use utf8;
use warnings;

use PVE::RedisManager::Exec;
use File::Path qw(make_path rmtree);
use File::Temp ();
use POSIX qw(strftime);
use Cwd qw(realpath);

use PVE::RedisManager::Caps;
use PVE::RedisManager::Directives;
use PVE::RedisManager::RedisConf;

my $BYTES_RE = qr/^(\d+)\s*(b|k|kb|m|mb|g|gb|t|tb)$/i;
my $DUR_RE   = qr/^(\d+)\s*(ms|s)$/i;
my $INT_RE   = qr/^-?\d+$/;

my %BYTES_MULT = (
    b => 1, k => 1024, kb => 1024,
    m => 1024**2, mb => 1024**2,
    g => 1024**3, gb => 1024**3,
    t => 1024**4, tb => 1024**4,
);

# ---------------------------------------------------------------------------
# Validazione di un singolo valore
# ---------------------------------------------------------------------------

sub _validate_value {
    my ($name, $value, $meta) = @_;
    my $t = $meta->{type};
    my $v = defined $value ? "$value" : '';

    if (defined $t && $t eq 'bool') {
        return "valore booleano atteso (yes/no), ricevuto '$v'"
            if lc($v) ne 'yes' && lc($v) ne 'no';
    } elsif (defined $t && $t eq 'int') {
        return "valore intero atteso, ricevuto '$v'" if $v !~ $INT_RE;
    } elsif (defined $t && $t eq 'bytes') {
        return "dimensione attesa (es. 128mb), ricevuta '$v'" if $v !~ $BYTES_RE;
    } elsif (defined $t && $t eq 'duration') {
        return "durata attesa (es. 100ms, 5s o intero), ricevuta '$v'"
            if $v !~ $DUR_RE && $v !~ $INT_RE;
    } elsif (defined $t && $t eq 'enum') {
        my $enum = $meta->{enum};
        if ($enum && @$enum) {
            my $lv = lc $v;
            return "valore non ammesso '$v': attesi " . join(', ', @$enum)
                if !grep { $_ eq $lv } @$enum;
        }
    }

    if ($name eq 'databases') {
        if ($v =~ $INT_RE) {
            my $n = $v + 0;
            return 'databases deve essere tra 1 e 16' if $n < 1 || $n > 16;
        }
    }

    if ($name eq 'requirepass') {
        # P0: l'autenticazione amministrativa è obbligatoria
        my $s = $v;
        $s =~ s/^\s+//;
        $s =~ s/\s+$//;
        return 'requirepass non può essere vuoto (autenticazione obbligatoria)'
            if $s eq '' || $s eq '""' || $s eq "''";
    }

    if ($name eq 'notify-keyspace-events') {
        return "flag eventi non validi: '$v' (attesi K E g \$ l s h z x e A)"
            if $v !~ /^[KEg\$lshzxeA]*$/;
    }

    if ($name eq 'save') {
        my $sv = $v;
        $sv =~ s/^\s+//;
        $sv =~ s/\s+$//;
        return undef if $sv eq '' || $sv eq '""';   # snapshot disabilitati
        my @parts = split(/\s+/, $sv);
        return "save richiede coppie 'secondi modifiche'" if @parts % 2;
        while (@parts) {
            my $s = shift @parts;
            my $c = shift @parts;
            return "coppia save non valida: '$s $c'"
                if $s !~ $INT_RE || $c !~ $INT_RE;
        }
    }

    if ($name eq 'port') {
        if ($v =~ $INT_RE) {
            my $n = $v + 0;
            return 'port deve essere tra 0 e 65535' if $n < 0 || $n > 65535;
        } else {
            return 'port deve essere un intero';
        }
    }

    return undef;
}

# ---------------------------------------------------------------------------
# Controlli a livello di sistema operativo
# ---------------------------------------------------------------------------

sub _slurp {
    my ($path) = @_;
    open(my $fh, '<', $path) or return undef;
    local $/ = undef;
    my $t = <$fh>;
    close($fh);
    return defined $t ? $t : undef;
}

sub _os_checks {
    my ($conf, $caps) = @_;
    my @notes;

    my $overcommit = '/proc/sys/vm/overcommit_memory';
    if (-f $overcommit) {
        my $v = _slurp($overcommit) // '';
        $v =~ s/\s+$//;
        if ($v ne '1') {
            push @notes, { type => 'os', directive => 'vm.overcommit_memory',
                message => "vm.overcommit_memory=$v: Redis raccomanda 1 "
                         . "(sysctl vm.overcommit_memory=1)" };
        }
    }

    my $thp = '/sys/kernel/mm/transparent_hugepage/enabled';
    if (-f $thp) {
        my $v = _slurp($thp) // '';
        if (index($v, 'never') < 0) {
            push @notes, { type => 'os', directive => 'transparent_hugepage',
                message => "THP attivo ($v): Redis raccomanda 'never'" };
        }
    }

    my $somaxconn = '/proc/sys/net/core/somaxconn';
    if (-f $somaxconn) {
        my $v = _slurp($somaxconn) // '';
        $v =~ s/\s+$//;
        my $backlog = 511;
        if ($conf && defined $conf->get('tcp-backlog') && !ref($conf->get('tcp-backlog'))) {
            $backlog = $conf->get('tcp-backlog') + 0;
        }
        if ($v =~ /^\d+$/ && $v < $backlog) {
            push @notes, { type => 'os', directive => 'net.core.somaxconn',
                message => "somaxconn=$v < tcp-backlog=$backlog" };
        }
    }

    # memoria: confronto maxmemory con memoria totale del nodo
    if ($conf) {
        my $mm = $conf->get('maxmemory');
        if (defined $mm && !ref($mm) && $mm ne '0') {
            if ($mm =~ $BYTES_RE) {
                my ($amount, $unit) = ($1 + 0, lc $2);
                my $val = $amount * ($BYTES_MULT{$unit} // 1);
                my $total = _physical_memory();
                if (defined $total && $val > $total) {
                    push @notes, { type => 'hardware', directive => 'maxmemory',
                        message => "maxmemory ($mm) supera la RAM del nodo ("
                                 . int($total / 1024**3) . ' GB)' };
                }
            }
        }
    }

    return \@notes;
}

sub _physical_memory {
    my $content = _slurp('/proc/meminfo');
    return undef if !defined $content;
    if ($content =~ /^MemTotal:\s+(\d+)\s+kB/m) {
        return $1 * 1024;
    }
    return undef;
}

# ---------------------------------------------------------------------------
# Boot test
# ---------------------------------------------------------------------------

# Accetta SOLO binari redis-server assoluti, esistenti ed eseguibili, che si
# dichiarano Redis server con --version.
sub _safe_binary {
    my ($binary) = @_;
    return undef if !defined $binary || $binary eq '';
    return undef if $binary !~ m{^/};
    return undef if !-f $binary || !-x $binary;
    my $pid = open(my $fh, '-|');
    return undef if !defined $pid;
    if (!$pid) {
        open(STDERR, '>&', \*STDOUT);
        # pveproxy gira con -T: gli argomenti vanno validati prima di exec e
        # il PATH ereditato va ripulito, altrimenti exec viene rifiutato.
        $ENV{PATH} = PVE::RedisManager::Exec::safe_path($ENV{PATH});
        my @safe = PVE::RedisManager::Exec::prepare($binary, '--version');
        { no warnings 'exec'; exec { $safe[0] } @safe; }
        POSIX::_exit(127);
    }
    local $/ = undef;
    my $out = <$fh> // '';
    close($fh);
    my $rc = $? >> 8;
    return undef if $rc != 0;
    return undef if index($out, 'Redis server') < 0;
    my $real = realpath($binary);
    return defined $real ? $real : $binary;
}

sub _which {
    my ($name) = @_;
    for my $d (split(/:/, $ENV{PATH} // '')) {
        next if $d eq '';
        my $p = "$d/$name";
        return $p if -f $p && -x $p;
    }
    return undef;
}

# Arresto SICURO del solo demone di test: prima shutdown via redis-cli,
# poi SIGTERM/SIGKILL sull'ESATTO pid registrato nel pidfile del workdir.
sub _stop_test_daemon {
    my ($workdir, $port, $password) = @_;
    {
        local $ENV{REDISCLI_AUTH} = $password if defined $password;
        my $pid = fork();
        if (defined $pid && !$pid) {
            open(STDOUT, '>', '/dev/null');
            open(STDERR, '>', '/dev/null');
            $ENV{PATH} = PVE::RedisManager::Exec::safe_path($ENV{PATH});
            my @safe = PVE::RedisManager::Exec::prepare('redis-cli', '-p', "$port", 'shutdown', 'nosave');
            { no warnings 'exec';
              exec { $safe[0] } @safe; }
            POSIX::_exit(127);
        }
        waitpid($pid, 0) if defined $pid;
    }

    my $pidfile = "$workdir/t.pid";
    return if !-f $pidfile;
    my $tpid = _slurp($pidfile) // '';
    $tpid =~ s/\s+//g;
    return if $tpid !~ /^\d+$/ || $tpid <= 1;
    for my $sig (POSIX::SIGTERM(), POSIX::SIGKILL()) {
        last if !kill($sig, $tpid);
        select(undef, undef, undef, 0.3);
    }
    return 1;
}

# Boot test: avvia redis-server con la configurazione su porta temporanea e
# verifica che raggiunga 'Ready to accept connections', poi arresta.
sub boot_test_conf {
    my ($text, %opts) = @_;
    my $binary  = $opts{binary};
    my $timeout = $opts{timeout} // 25;

    $binary = _which('redis-server') if !defined $binary;
    if (!_safe_binary($binary)) {
        return { error => 'binario redis-server non valido o non trovato' };
    }

    my $workdir = File::Temp::tempdir('prm-boottest-XXXXXX', TMPDIR => 1, CLEANUP => 0);
    chmod(0700, $workdir);

    my $port = PVE::RedisManager::Caps::free_port();
    my $conf_path = "$workdir/test.conf";
    open(my $cf, '>', $conf_path) or return { error => "impossibile scrivere $conf_path: $!" };
    print {$cf} $text;
    close($cf);
    chmod(0600, $conf_path);

    my $password;
    if ($text =~ /^requirepass\s+(\S+)/m) {
        $password = $1;
        $password =~ s/^["']//;
        $password =~ s/["']$//;
    }

    my $ok = eval {
        my @cmd = ($binary, $conf_path, '--port', "$port",
                   '--pidfile', "$workdir/t.pid", '--logfile', "$workdir/t.log",
                   '--daemonize', 'yes', '--dir', $workdir,
                   '--protected-mode', 'yes');
        my $pid = fork();
        die "fork fallito\n" if !defined $pid;
        if (!$pid) {
            open(STDOUT, '>', "$workdir/boot.out");
            open(STDERR, '>&', \*STDOUT);
            $ENV{PATH} = PVE::RedisManager::Exec::safe_path($ENV{PATH});
            my @safe = PVE::RedisManager::Exec::prepare(@cmd);
            { no warnings 'exec'; exec { $safe[0] } @safe; }
            POSIX::_exit(127);
        }
        waitpid($pid, 0);
        my $rc = $? >> 8;
        if ($rc != 0) {
            my $log = _slurp("$workdir/t.log") // _slurp("$workdir/boot.out") // '';
            return { error => 'avvio fallito', log => $log };
        }

        my $deadline = time() + $timeout;
        my @warnings;
        my $pidfile = "$workdir/t.pid";
        while (time() < $deadline) {
            # Se il processo non e' mai partito (config invalida) non ha senso
            # attendere il timeout completo: entro pochi istanti il pidfile
            # manca e il log contiene l'errore fatale.
            # Config invalida: Redis scrive l'errore fatale nel log ed esce
            # subito. Si evita di attendere inutilmente il timeout completo.
            my $early = _slurp("$workdir/t.log") // '';
            if ($early =~ /(Bad directive or wrong number of arguments|FATAL CONFIG FILE ERROR|Unresolved Configuration|aborting)/i) {
                _stop_test_daemon($workdir, $port, $password);
                return { error => 'avvio fallito', log => $early };
            }
            my $ping = _redis_cli($port, $password, 'ping');
            if (defined $ping && $ping =~ /PONG/) {
                my $log = _slurp("$workdir/t.log") // '';
                for my $line (split /\n/, $log) {
                    if ($line =~ /^# WARNING/ || index($line, '# Warning') >= 0) {
                        my $w = $line;
                        $w =~ s/^.*?Warning//;
                        $w =~ s/^[:\s]+//;
                        $w =~ s/\s+$//;
                        push @warnings, $w if $w ne '';
                    }
                }
                _redis_cli($port, $password, 'shutdown', 'nosave');
                return { ok => 1, log => $log, warnings => [ @warnings[0 .. ($#warnings > 7 ? 7 : $#warnings)] ] }
                    if @warnings;
                return { ok => 1, log => $log, warnings => [] };
            }
            select(undef, undef, undef, 0.3);
        }
        my $log = _slurp("$workdir/t.log") // '';
        _stop_test_daemon($workdir, $port, $password);
        return { error => 'timeout: istanza non pronta', log => $log };
    };

    my $result = $ok;
    if (!defined $result) {
        my $err = $@;
        $result = { error => 'errore: ' . ("$err") };
    }

    select(undef, undef, undef, 0.3);
    rmtree($workdir) if -d $workdir;
    return $result;
}

sub _redis_cli {
    my ($port, $password, @args) = @_;

    # La password non viene mai passata sulla linea di comando: usa
    # REDISCLI_AUTH (stessa scelta del backend Python, marcatore S04).
    # NOTA: 'local' deve essere incondizionato. Scrivere
    #     local $ENV{X} = $v if defined $v;
    # localizza la variabile solo quando la condizione e' vera; altrimenti il
    # valore resta globale e puo' propagarsi ai processi successivi.
    local $ENV{REDISCLI_AUTH};
    $ENV{REDISCLI_AUTH} = $password if defined $password;

    my $pid = open(my $fh, '-|');
    return undef if !defined $pid;
    if (!$pid) {
        open(STDERR, '>', '/dev/null');
        $ENV{PATH} = PVE::RedisManager::Exec::safe_path($ENV{PATH});
        my @safe = PVE::RedisManager::Exec::prepare('redis-cli', '-p', "$port", @args);
        { no warnings 'exec';
          exec { $safe[0] } @safe; }
        POSIX::_exit(127);
    }
    local $/ = undef;
    my $out = <$fh>;
    close($fh);
    # Propagazione dell'esito, come fa il Python (returncode != 0 -> guasto).
    # Senza questo controllo un 'PING' verso una porta chiusa restituiva ''
    # indistinguibile da un successo.
    my $rc = $? >> 8;
    return undef if $rc != 0;
    return defined $out ? $out : undef;
}

# ---------------------------------------------------------------------------
# Pipeline principale
# ---------------------------------------------------------------------------

sub validate_conf {
    my ($text, %opts) = @_;
    my $version   = $opts{version};
    my $boot_test = $opts{boot_test} ? 1 : 0;
    my $binary    = $opts{binary};

    my (@errors, @warnings, @notes);

    # 1. sintassi
    my $conf = eval { PVE::RedisManager::RedisConf->new(text => $text) };
    if (my $e = $@) {
        # RedisConf usa die() per gli errori di parsing: va rimosso il
        # suffisso " at FILE line N." che Perl aggiunge, altrimenti il
        # messaggio differisce da quello del backend Python.
        my $msg = "$e";
        $msg =~ s/\s+at\s+\S+\s+line\s+\d+\.?\s*$//;
        $msg =~ s/\s+$//;
        push @errors, { type => 'syntax', message => $msg };
        return { ok => 0, errors => \@errors, warnings => \@warnings,
                 notes => \@notes, conf => undef };
    }

    # 2. capacità per versione
    my $caps;
    if (defined $version && $version ne '') {
        $caps = PVE::RedisManager::Caps::capabilities_for($version);
        if (!$caps) {
            push @warnings, { type => 'caps', message =>
                "report di capacità non disponibile per Redis $version; "
              . "eseguire 'prm caps refresh' o avviare la calibrazione dalla GUI" };
        }
    }

    my %known = $caps ? map { $_ => 1 } keys %{ $caps->{directives} } : ();

    for my $name (@{ $conf->names() }) {
        next if $name eq 'include';
        next if !$caps;
        next if $known{$name};
        my $hint = PVE::RedisManager::Directives::migrate_hint($name);
        if ($hint && $hint->{kind} eq 'renamed') {
            push @warnings, { type => 'deprecated', directive => $name,
                message => "'$name' rinominata in '$hint->{to}' "
                         . "(da Redis $hint->{since})" };
        } elsif ($hint && $hint->{kind} eq 'removed') {
            push @warnings, { type => 'removed', directive => $name,
                message => "'$name' rimossa in Redis $hint->{since}: "
                         . ($hint->{note} // '') };
        } elsif ($hint && $hint->{kind} eq 'deprecated') {
            push @warnings, { type => 'deprecated', directive => $name,
                message => "'$name' deprecata: " . ($hint->{note} // '') };
        } else {
            push @notes, { type => 'custom', directive => $name,
                message => "'$name' non è catalogata per questa versione; "
                         . "verrà preservata così com'è" };
        }
    }

    # 3. valori per direttive catalogate
    if ($caps) {
        for my $name (@{ $conf->names() }) {
            next if !$known{$name};
            my $meta = $caps->{directives}->{$name};
            for my $value (@{ $conf->get_all($name) }) {
                my $v_err = _validate_value($name, $value, $meta);
                if ($v_err) {
                    push @errors, { type => 'value', directive => $name,
                                    value => $value, message => $v_err };
                }
            }
        }
    }

    # 4. note di sistema (OS level)
    push @notes, @{ _os_checks($conf, $caps) };

    # 5. boot test opzionale
    my $boot;
    if ($boot_test && !@errors) {
        $boot = boot_test_conf($text, binary => $binary);
        if ($boot->{error}) {
            my $log = $boot->{log} // '';
            $log = substr($log, -600) if length($log) > 600;
            push @errors, { type => 'boot', message => $boot->{error},
                            log => $log };
        } elsif ($boot->{warnings} && @{ $boot->{warnings} }) {
            push @warnings, map { { type => 'boot', message => $_ } }
                                @{ $boot->{warnings} };
        }
    }

    return {
        ok       => @errors ? 0 : 1,
        errors   => \@errors,
        warnings => \@warnings,
        notes    => \@notes,
        conf     => $conf,
        boot_test => $boot,
        caps     => $caps ? { version => $version,
                              directives => scalar(keys %known) } : undef,
    };
}

# ---------------------------------------------------------------------------
# Classificazione dell'impatto di un insieme di modifiche
# ---------------------------------------------------------------------------

sub classify_impact {
    my ($changes, $caps) = @_;
    my (@hot, @restart, @os_level, @hardware);

    my %OS_NAMES = map { $_ => 1 } qw(
        vm.overcommit_memory transparent_hugepage net.core.somaxconn
        vm.swappiness
    );

    for my $name (sort keys %$changes) {
        my ($old, $new) = @{ $changes->{$name} };
        if ($OS_NAMES{$name}) {
            push @os_level, { name => $name, old => $old, new => $new };
            next;
        }
        my $meta = ($caps && $caps->{directives})
                 ? ($caps->{directives}->{$name} // {})
                 : {};
        my $needs = !$meta->{hot}
                 || PVE::RedisManager::Directives::restart_recommended($name);
        if ($needs) {
            push @restart, { name => $name, old => $old, new => $new };
        } else {
            push @hot, { name => $name, old => $old, new => $new };
        }
    }

    for my $c (@hot, @restart) {
        if ($c->{name} eq 'maxmemory') {
            push @hardware, { name => 'maxmemory',
                message => 'verificare che la RAM del nodo sia sufficiente' };
            last;
        }
    }

    return {
        hot               => \@hot,
        restart           => \@restart,
        os_level          => \@os_level,
        hardware          => \@hardware,
        requires_restart  => @restart ? 1 : 0,
        requires_os       => @os_level ? 1 : 0,
        requires_hardware => @hardware ? 1 : 0,
    };
}

1;
