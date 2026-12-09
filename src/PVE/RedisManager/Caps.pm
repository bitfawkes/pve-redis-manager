package PVE::RedisManager::Caps;

# Rilevamento dinamico delle capacità della versione Redis installata.
# Porting 1:1 di prm/caps.py.
#
# Non ci si affida a un elenco statico: per ogni binario redis-server trovato
# si genera un "report di capacità" che include tutte le direttive conosciute
# da CONFIG GET *, i valori di default e lo stato di modificabilità a caldo
# (rilevato empiricamente con CONFIG SET dello stesso valore).

use strict;
use utf8;
use warnings;

use PVE::RedisManager::Exec;
use File::Path qw(make_path);
use IO::Socket::INET;
use JSON::PP;
use POSIX qw(strftime);
use Cwd qw(realpath);

use PVE::RedisManager::Paths;
use PVE::RedisManager::Directives;

my $VERSION_RE = qr/v=(\d+\.\d+\.\d+)/;
my $JSON = JSON::PP->new->canonical->pretty;

# ---------------------------------------------------------------------------
# Utilità
# ---------------------------------------------------------------------------

sub parse_version {
    my ($raw) = @_;
    $raw = '' if !defined $raw;
    if ($raw =~ $VERSION_RE) {
        return $1;
    }
    if ($raw =~ /(\d+\.\d+(?:\.\d+)?)/) {
        return $1;
    }
    return 'unknown';
}

# Esegue un comando catturando stdout e stderr. Restituisce (out, err, rc).
sub _run {
    my (@cmd) = @_;
    my $pid = open(my $fh, '-|');
    return ('', 'fork fallito', -1) if !defined $pid;
    if (!$pid) {
        open(STDERR, '>&', \*STDOUT);
        # pveproxy gira con -T: senza untaint exec rifiuta il PATH ereditato.
        $ENV{PATH} = PVE::RedisManager::Exec::safe_path($ENV{PATH});
        my @safe = PVE::RedisManager::Exec::prepare(@cmd);
        { no warnings 'exec'; exec { $safe[0] } @safe; }
        POSIX::_exit(127);
    }
    local $/ = undef;
    my $out = <$fh>;
    close($fh);
    my $rc = $? >> 8;
    $out = '' if !defined $out;
    return ($out, '', $rc);
}

# Porta libera effimera su 127.0.0.1.
sub free_port {
    my ($prefer) = @_;
    $prefer = 0 if !defined $prefer;
    my $sock = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1',
        LocalPort => $prefer || 0,
        Proto     => 'tcp',
        Listen    => 1,
        ReuseAddr => 1,
    ) or return undef;
    my $port = $sock->sockport();
    close($sock);
    return $port;
}

# Interroga redis-cli su una porta.
sub _cli {
    my ($port, @args) = @_;
    my $password;
    if (@args && ref($args[-1]) eq 'HASH') {
        my $o = pop @args;
        $password = $o->{password};
    }
    local $ENV{REDISCLI_AUTH} = $password if defined $password;
    my ($out) = _run('redis-cli', '-p', "$port", @args);
    return $out;
}

# Percorsi dei report
sub report_path {
    my ($version) = @_;
    return PVE::RedisManager::Paths::caps_dir() . "/redis-$version.json";
}

sub save_report {
    my ($report) = @_;
    PVE::RedisManager::Paths::ensure_dirs();
    my $path = report_path($report->{redis_version});
    open(my $fh, '>', $path) or die "impossibile scrivere $path: $!\n";
    print {$fh} $JSON->encode($report);
    close($fh) or die "chiusura $path fallita: $!\n";
    chmod(0644, $path);
    return $path;
}

sub load_report {
    my ($version) = @_;
    my $path = report_path($version);
    return undef if !-f $path;
    open(my $fh, '<', $path) or return undef;
    local $/ = undef;
    my $txt = <$fh>;
    close($fh);
    my $rep = eval { $JSON->decode($txt // '') };
    return $rep;
}

sub list_reports {
    my @out;
    my $dir = PVE::RedisManager::Paths::caps_dir();
    return \@out if !-d $dir;
    opendir(my $dh, $dir) or return \@out;
    my @files = sort grep { /^redis-.*\.json$/ } readdir($dh);
    closedir($dh);
    for my $f (@files) {
        my $rep = eval {
            open(my $fh, '<', "$dir/$f") or die;
            local $/ = undef;
            my $t = <$fh>;
            close($fh);
            $JSON->decode($t // '');
        };
        next if !$rep || !$rep->{redis_version};
        push @out, {
            version      => $rep->{redis_version},
            binary       => $rep->{binary},
            generated_at => $rep->{generated_at},
            directives   => scalar(keys %{ $rep->{directives} // {} }),
        };
    }
    return \@out;
}

# ---------------------------------------------------------------------------
# Scoperta dei binari
# ---------------------------------------------------------------------------

sub _which {
    my ($name) = @_;
    for my $d (split(/:/, $ENV{PATH} // '')) {
        next if $d eq '';
        my $p = "$d/$name";
        return $p if -f $p && -x $p;
    }
    return undef;
}

# "/etc/pve/local" -> "/etc/pve/local" (risolve i symlink come realpath)
sub _realpath {
    my ($p) = @_;
    my $r = realpath($p);
    return defined $r ? $r : $p;
}

sub find_binaries {
    my %found;
    my %candidates;

    my $p = _which('redis-server');
    $candidates{$p} = 1 if defined $p;

    my @dirs = (split(/:/, $ENV{PATH} // ''),
                '/usr/local/bin', '/opt/redis/bin', '/usr/local/redis/bin');
    for my $d (@dirs) {
        next if !$d || !-d $d;
        opendir(my $dh, $d) or next;
        for my $f (readdir($dh)) {
            next if $f !~ /^redis-server[\d.-]*$/;
            $candidates{"$d/$f"} = 1;
        }
        closedir($dh);
    }

    for my $base ('/opt/redis', '/usr/local/redis') {
        next if !-d $base;
        opendir(my $dh, $base) or next;
        for my $ver (readdir($dh)) {
            next if $ver =~ /^\./;
            my $bin = "$base/$ver/bin/redis-server";
            $candidates{$bin} = 1 if -f $bin && -x $bin;
        }
        closedir($dh);
    }

    my %seen_real;
    for my $c (sort keys %candidates) {
        my $real = _realpath($c);
        next if $seen_real{$real}++;
        my ($out) = _run($c, '--version');
        next if !defined $out || $out eq '';
        my $ver = parse_version($out);
        $found{$c} = { binary => $c, version => $ver, raw => $out };
    }
    return \%found;
}

# ---------------------------------------------------------------------------
# Calibrazione
# ---------------------------------------------------------------------------

sub _probe_hot {
    my ($port, $name, $default) = @_;
    my $out = eval { _cli($port, 'CONFIG', 'SET', $name, $default) };
    if (!defined $out) {
        return (0, 'errore di esecuzione');
    }
    $out =~ s/^\s+//;
    $out =~ s/\s+$//;
    return (1, undef) if $out =~ /^OK$/i;
    return (0, 'immutable') if index(lc($out), 'immutable') >= 0;
    my $short = substr($out, 0, 160);
    return (0, $short);
}

# Genera il report di capacità per un binario redis-server.
# Quoting per il protocollo testuale di Redis: valori con spazi o caratteri
# speciali vanno racchiusi tra virgolette doppie, con escape di \ e ".
sub _quote_redis {
    my ($v) = @_;
    $v = '' if !defined $v;
    return $v if $v =~ m{\A[A-Za-z0-9_.:\-+/]*\z};
    $v =~ s/([\\"])/\\$1/g;
    return "\"$v\"";
}

# Verifica quali direttive sono modificabili a caldo, con UNA sola connessione.
#
# PERCHE' NON UNA CHIAMATA A redis-cli PER DIRETTIVA
# --------------------------------------------------
# _probe_hot avvia un processo per ogni direttiva: ~200 processi rendevano la
# calibrazione lentissima (l'endpoint capabilities/refresh andava in timeout).
#
# PERCHE' NON `redis-cli --pipe`
# ------------------------------
# --pipe riporta solo il TOTALE degli errori ("errors: N"), non quali comandi
# hanno fallito: non e' possibile attribuire l'esito alla singola direttiva,
# e tutte risultavano modificabili a caldo.
#
# SOLUZIONE: socket RESP diretto
# ------------------------------
# Si apre un socket TCP verso l'istanza di calibrazione e si parla il
# protocollo RESP: per ogni comando si legge la risposta. Una sola
# connessione, un esito preciso per ogni direttiva, nessun processo esterno.
# IO::Socket::INET fa parte del core Perl: nessuna dipendenza nuova.
#
# Restituisce un hashref: nome => { hot => 0|1, probe_error => undef|stringa }
sub _probe_hot_batch {
    my ($port, $defaults) = @_;

    my @names = sort keys %$defaults;
    return {} if !@names;

    my $sock = eval { IO::Socket::INET->new(
        PeerAddr => '127.0.0.1', PeerPort => $port,
        Proto => 'tcp', Timeout => 10) };
    if (!$sock) {
        # nessuna connessione: si ricade sul probe singolo
        my %res;
        for my $name (@names) {
            my ($hot, $err) = _probe_hot($port, $name, $defaults->{$name});
            $res{$name} = { hot => $hot, probe_error => $err };
        }
        return \%res;
    }
    binmode($sock);

    my %res;
    for my $name (@names) {
        my $default = $defaults->{$name};
        # CONFIG GET puo' restituire piu' valori: si normalizza a stringa.
        $default = ref $default eq 'ARRAY' ? join(' ', @$default)
                 : !defined $default      ? ''
                 :                          "$default";

        my $reply = _resp_command($sock, 'CONFIG', 'SET', $name, $default);

        if (defined $reply && !ref $reply && $reply =~ /\A\+OK/) {
            $res{$name} = { hot => 1, probe_error => undef };
        }
        elsif (defined $reply && !ref $reply && index(lc $reply, 'immutable') >= 0) {
            $res{$name} = { hot => 0, probe_error => 'immutable' };
        }
        elsif (defined $reply && ref $reply eq 'HASH') {
            # risposta di errore gia' decodificata
            my $m = $reply->{error} // 'errore';
            $res{$name} = {
                hot => 0,
                probe_error => (index(lc $m, 'immutable') >= 0)
                                 ? 'immutable' : substr($m, 0, 160),
            };
        }
        else {
            $res{$name} = { hot => 0, probe_error => 'risposta non interpretabile' };
        }
    }
    close($sock);
    return \%res;
}

# Invia un comando RESP e legge una risposta.
# Restituisce: "+OK..." come stringa, { error => "..." } per gli errori,
# arrayref per le risposte multiple, undef se la connessione si chiude.
sub _resp_command {
    my ($sock, @args) = @_;

    my $cmd = '*' . scalar(@args) . "\r\n";
    for my $a (@args) {
        $a = '' if !defined $a;
        my $len = length($a);
        $cmd .= "\$$len\r\n$a\r\n";
    }
    my $written = eval { syswrite($sock, $cmd) };
    return undef if !defined $written;

    return _resp_read($sock);
}

sub _resp_read {
    my ($sock) = @_;

    my $line = eval { <$sock> };
    return undef if !defined $line;
    $line =~ s/\r?\n\z//;
    return undef if $line eq '';

    my $type = substr($line, 0, 1);
    my $rest = substr($line, 1);

    if ($type eq '+') { return "+$rest" }
    if ($type eq '-') { return { error => $rest } }
    if ($type eq ':') { return 0 + $rest }

    if ($type eq '$') {
        my $len = 0 + $rest;
        return undef if $len < 0;
        my $buf = '';
        while (length($buf) < $len + 2) {
            my $n = sysread($sock, my $chunk, $len + 2 - length($buf));
            return undef if !defined $n || $n == 0;
            $buf .= $chunk;
        }
        return substr($buf, 0, $len);
    }

    if ($type eq '*') {
        my $count = 0 + $rest;
        return undef if $count < 0;
        my @items;
        for (1 .. $count) {
            my $v = _resp_read($sock);
            return undef if !defined $v;
            push @items, $v;
        }
        return \@items;
    }

    return undef;
}

# ---------------------------------------------------------------------------
# Igiene delle istanze di calibrazione
# ---------------------------------------------------------------------------
# Ogni calibrazione avvia un redis-server temporaneo. Queste strutture
# permettono di chiuderlo e di rimuovere la directory anche quando il processo
# viene interrotto (timeout, SIGTERM, eccezione) prima della fine della
# funzione: in quel caso il cleanup in coda non viene raggiunto e l'istanza
# resta viva per sempre. E' esattamente cio' che si e' verificato in produzione:
# due redis-server orfani attivi da 14 ore su porte 35377 e 43963, con le
# rispettive directory /tmp/prm-calib-* ancora sul disco.
our @CALIB_ACTIVE = ();
our $CALIB_HOOKED = 0;

sub _calib_cleanup_all {
    while (my $c = pop @CALIB_ACTIVE) {
        # Chiude l'istanza temporanea. La porta e' quella effimera allocata da
        # free_port(): non puo' mai essere l'istanza di produzione.
        eval { _cli($c->{port}, 'shutdown', 'nosave') } if $c->{port};
        # Se lo shutdown graceful non basta, termina il figlio tramite pidfile.
        eval {
            my $pidfile = "$c->{workdir}/calib.pid";
            if (-f $pidfile) {
                open(my $pf, '<', $pidfile) or die;
                my $pid = <$pf>;
                close($pf);
                if (defined $pid && $pid =~ /\A\s*(\d+)/) {
                    my $p = $1;
                    kill('TERM', $p);
                    select(undef, undef, undef, 0.2);
                    kill('KILL', $p) if kill(0, $p);
                }
            }
        };
        eval {
            require File::Path;
            File::Path::rmtree($c->{workdir})
                if $c->{workdir} && -d $c->{workdir};
        };
    }
}

# Eseguito alla terminazione del processo, per qualunque causa.
END { _calib_cleanup_all() }

sub calibrate {
    my ($binary) = @_;
    my ($ver_out) = _run($binary, '--version');
    my $version = parse_version($ver_out);

    require File::Temp;
    my $workdir = File::Temp::tempdir('prm-calib-XXXXXX', TMPDIR => 1, CLEANUP => 0);
    my $port = free_port();

    # Da questo punto l'istanza temporanea esiste: registrarla permette al
    # cleanup (END / errore) di chiuderla comunque vada il processo.
    push @CALIB_ACTIVE, { port => $port, workdir => $workdir };

    my $conf = "$workdir/calib.conf";

    open(my $cf, '>', $conf) or die "impossibile scrivere $conf: $!\n";
    print {$cf} "port $port\nbind 127.0.0.1\nprotected-mode yes\n"
              . "daemonize yes\npidfile $workdir/calib.pid\n"
              . "logfile $workdir/calib.log\ndir $workdir\n"
              . "save \"\"\nappendonly no\n";
    close($cf);

    my $boot_rc;
    {
        my $pid = fork();
        die "fork fallito\n" if !defined $pid;
        if (!$pid) {
            open(STDOUT, '>', "$workdir/boot.out");
            open(STDERR, '>&', \*STDOUT);
            # pveproxy gira con -T: PATH va ripulito prima di exec.
            $ENV{PATH} = PVE::RedisManager::Exec::safe_path($ENV{PATH});
            my @safe = PVE::RedisManager::Exec::prepare($binary, $conf);
            { no warnings 'exec'; exec { $safe[0] } @safe; }
            POSIX::_exit(127);
        }
        waitpid($pid, 0);
        $boot_rc = $? >> 8;
    }
    die "avvio calibrazione fallito: rc=$boot_rc\n" if $boot_rc != 0;

    my $deadline = time() + 15;
    my $ok = 0;
    while (time() < $deadline) {
        my $pong = eval { _cli($port, 'ping') };
        if (defined $pong && $pong =~ /PONG/) { $ok = 1; last; }
        select(undef, undef, undef, 0.25);
    }
    if (!$ok) {
        my $log = do { local (@ARGV, $/) = ("$workdir/calib.log"); -f "$workdir/calib.log" ? <> : '' };
        die "istanza di calibrazione non raggiungibile: " . substr($log // '', -500) . "\n";
    }

    my $raw = eval { _cli($port, 'CONFIG', 'GET', '*') } // '';
    my @lines = split /\n/, $raw;
    my %defaults;
    for (my $i = 0; $i < @lines - 1; $i += 2) {
        $defaults{ $lines[$i] } = $lines[ $i + 1 ];
    }

    # una sola connessione per tutte le direttive (vedi _probe_hot_batch)
    my $probed = _probe_hot_batch($port, \%defaults);

    my %directives;
    for my $name (keys %defaults) {
        my $default = $defaults{$name};
        $default = ref $default eq 'ARRAY' ? join(' ', @$default)
                 : !defined $default      ? ''
                 :                          "$default";
        my $p = $probed->{$name} // { hot => 0, probe_error => 'non verificata' };
        $directives{$name} = {
            default     => $default,
            type        => PVE::RedisManager::Directives::infer_type($name, $default),
            hot         => $p->{hot},
            probe_error => $p->{probe_error},
        };
    }

    my %report = (
        redis_version => $version,
        binary        => _realpath($binary),
        generated_at  => strftime('%Y-%m-%dT%H:%M:%S%z', localtime()),
        source        => 'CONFIG GET * + probe CONFIG SET',
        directives    => \%directives,
    );
    save_report(\%report);

    eval { _cli($port, 'shutdown', 'nosave') };
    select(undef, undef, undef, 0.3);
    require File::Path;
    File::Path::rmtree($workdir) if -d $workdir;

    return \%report;
}

# Report capacità + integrazione catalogo statico per una versione.
sub capabilities_for {
    my ($version) = @_;
    my $rep = load_report($version);
    return undef if !$rep;

    my %enriched;
    for my $name (keys %{ $rep->{directives} // {} }) {
        my $info = $rep->{directives}->{$name};
        my $hint = PVE::RedisManager::Directives::migrate_hint($name);
        my %e = %$info;
        $e{section}     = PVE::RedisManager::Directives::section_for($name);
        $e{description} = PVE::RedisManager::Directives::description_for($name);
        $e{enum}        = PVE::RedisManager::Directives::enum_for($name);
        $e{migration}   = $hint;
        $e{restart_recommended} =
            (!$info->{hot} || PVE::RedisManager::Directives::restart_recommended($name)) ? 1 : 0;
        $enriched{$name} = \%e;
    }

    return {
        redis_version => $rep->{redis_version},
        binary        => $rep->{binary},
        generated_at  => $rep->{generated_at},
        directives    => \%enriched,
        migrations    => PVE::RedisManager::Directives::migrations(),
    };
}

1;
