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
        { no warnings 'exec'; exec { $cmd[0] } @cmd; }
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
sub calibrate {
    my ($binary) = @_;
    my ($ver_out) = _run($binary, '--version');
    my $version = parse_version($ver_out);

    require File::Temp;
    my $workdir = File::Temp::tempdir('prm-calib-XXXXXX', TMPDIR => 1, CLEANUP => 0);
    my $port = free_port();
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
            { no warnings 'exec'; exec { $binary } $binary, $conf; }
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

    my %directives;
    for my $name (keys %defaults) {
        my $default = $defaults{$name};
        my ($hot, $err) = _probe_hot($port, $name, $default);
        $directives{$name} = {
            default     => $default,
            type        => PVE::RedisManager::Directives::infer_type($name, $default),
            hot         => $hot,
            probe_error => $err,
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
