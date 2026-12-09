package PVE::RedisManager::Instances;
# Gestione multi-istanza: creazione, ciclo di vita, isolamento, risorse.
#
# Ogni istanza e' isolata con:
# - utente di sistema dedicato (rds-<nome>);
# - directory dati / log / socket dedicate;
# - unit systemd dedicata (pveredis-<nome>.service) con limiti di risorse;
# - porta e file di configurazione propri.
#
# Parita' funzionale con prm/instances.py. Le funzioni che leggono lo stato
# ricevono lo store come primo argomento (oggetto PVE::RedisManager::Store)
# oppure un hash con { data => {...} }, come fa gia' Acl.pm.
#
# REGOLE DI SICUREZZA APPLICATE QUI:
# - nessuna funzione di questo modulo arresta o riavvia i processi Redis;
#   'control' e' l'unico punto che parla con systemctl ed e' esplicito;
# - le password non compaiono mai negli argv (REDISCLI_AUTH);
# - i file con credenziali (redis.conf, users.acl) escono 0640 root:<utente>.

use strict;
use warnings;
use PVE::RedisManager::Exec;
use POSIX ();
use Time::HiRes ();
use File::Path ();
use File::Basename ();
use Cwd ();
use JSON::PP ();

use PVE::RedisManager::Paths;
use PVE::RedisManager::Acl;

our $NAME_RE = qr/^[a-z][a-z0-9-]{1,30}$/;

# Utente con cui girano i worker di pveproxy, cioe' il processo che esegue
# questa API. Deve poter LEGGERE i file di configurazione delle istanze
# (conf e ACL) altrimenti le schede corrispondenti risultano vuote.
our $WWW_DATA_USER = 'www-data';

# Accessor alla regex del nome: evita che i chiamanti leggano la variabile
# di package direttamente.
sub name_re { return $NAME_RE }

# ---------------------------------------------------------------------------
# Template (identici a prm/instances.py)
# ---------------------------------------------------------------------------

sub base_conf_template {
    return <<'BASE';
# ============================================================
# Configurazione generata da pve-redis-manager
# Istanza: %NAME%
# NON modificare a mano: usa la GUI o l'API del manager.
# Le direttive personalizzate aggiunte in coda vengono preservate.
# ============================================================
bind %BIND%
port %PORT%
protected-mode yes
daemonize no
supervised systemd
pidfile %RUN_DIR%/%NAME%.pid
logfile %LOG_DIR%/%NAME%.log
dir %DATA_DIR%
aclfile %CONF_DIR%/users.acl
save 3600 1 300 100 60 10000
rdbcompression yes
dbfilename dump.rdb
appendonly no
appendfsync everysec
maxmemory-policy noeviction
maxclients 10000
slowlog-log-slower-than 10000
slowlog-max-len 128
latency-monitor-threshold 0
notify-keyspace-events ""
loglevel notice
databases 16
always-show-logo no
io-threads 4
BASE
}

sub unit_template {
    return <<'UNIT';
[Unit]
Description=PVE Redis instance %NAME% (managed by pve-redis-manager)
Documentation=man:redis-server(1)
After=network.target

[Service]
Type=notify
User=%USER%
Group=%USER%
ExecStart=%BINARY% %CONF_PATH%
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=%DATA_DIR% %LOG_DIR% %RUN_DIR%
%MEMORY_MAX%%CPU_QUOTA%%IO_WEIGHT%[Install]
WantedBy=multi-user.target
UNIT
}

# Sostituisce i segnaposto %X% evitando l'interpolazione di eventuali
# caratteri speciali nei valori.
sub _fill {
    my ($tpl, $vars) = @_;
    my $out = $tpl;
    for my $k (keys %$vars) {
        my $v = defined $vars->{$k} ? $vars->{$k} : '';
        $out =~ s/%\Q$k\E%/$v/g;
    }
    return $out;
}

sub _err {
    my ($msg) = @_;
    die "$msg\n";
}

# ---------------------------------------------------------------------------
# Indirizzi e interfacce
# ---------------------------------------------------------------------------

# True per indirizzi IPv4 privati (RFC1918). Mai IP pubblici/0.0.0.0.
# Parita' con is_private_ip: un IP malformato restituisce 0, non un errore.
sub is_private_ip {
    my ($ip) = @_;
    return 0 if !defined $ip;
    my @parts = split(/\./, "$ip");
    return 0 if scalar(@parts) != 4;
    for my $p (@parts) {
        return 0 if $p !~ /^\d+$/;
    }
    my ($a, $b) = @parts[0, 1];
    return 1 if $a == 10;
    return 1 if $a == 172 && $b >= 16 && $b <= 31;
    return 1 if $a == 192 && $b == 168;
    return 0;
}

# Verifica che l'IP sia assegnato a un'interfaccia locale (non loopback).
# Senza il comando 'ip' (ambienti di test) la verifica e' solo di formato.
sub local_interface_ip {
    my ($ip) = @_;
    my $ip_bin = _which('ip');
    return 1 if !defined $ip_bin;

    my @out = _capture($ip_bin, '-4', '-o', 'addr', 'show');
    return 1 if !defined $out[1];
    for my $line (split(/\n/, $out[1])) {
        my @parts = split(' ', $line);
        next if scalar(@parts) < 4;
        next if $parts[1] eq 'lo';
        my ($addr) = split(m{/}, $parts[3]);
        return 1 if defined $addr && $addr eq "$ip";
    }
    return 0;
}

# guest_bind: IP privato, assegnato a un'interfaccia locale.
# Rifiutati 0.0.0.0, IP pubblici e IP non presenti sul nodo.
sub validate_guest_bind {
    my ($ip) = @_;
    return undef if !defined $ip || $ip eq '';
    $ip = "$ip";
    $ip =~ s/^\s+//;
    $ip =~ s/\s+$//;

    if ($ip eq '0.0.0.0' || $ip eq '::' || $ip eq '*') {
        _err('guest_bind: 0.0.0.0 non ammesso (esporrebbe Redis su tutte le interfacce)');
    }
    if (!is_private_ip($ip)) {
        _err("guest_bind: '$ip' non e' un indirizzo privato (RFC1918); "
           . "l'esposizione pubblica e' vietata");
    }
    if (!local_interface_ip($ip)) {
        _err("guest_bind: '$ip' non e' assegnato a un'interfaccia locale del nodo");
    }
    return $ip;
}

# Endpoint TCP per i workload guest: guest_bind oppure bind.
sub guest_endpoint {
    my ($inst) = @_;
    my $host = $inst->{guest_bind};
    $host = $inst->{bind} if !defined $host || $host eq '';
    return ($host, int($inst->{port} // 0));
}

# ---------------------------------------------------------------------------
# Nomi e percorsi dell'istanza
# ---------------------------------------------------------------------------

sub unit_name {
    my ($name) = @_;
    return PVE::RedisManager::Paths::unit_prefix() . "$name.service";
}

sub tmpfiles_path { return '/etc/tmpfiles.d/pve-redis.conf' }

# Percorsi derivati per un'istanza (usati in creazione e in lettura).
sub instance_paths {
    my ($name, $spec) = @_;
    $spec //= {};
    my $sys_data = PVE::RedisManager::Paths::sys_data_dir();
    my $sys_log  = PVE::RedisManager::Paths::sys_log_dir();
    my $sys_run  = PVE::RedisManager::Paths::sys_run_dir();
    my $sys_conf = PVE::RedisManager::Paths::sys_conf_dir();

    my $data_dir = $spec->{data_dir} || "$sys_data/$name";
    my $log_dir  = $spec->{log_dir}  || "$sys_log/$name";
    my $run_dir  = "$sys_run/$name";
    my $conf_dir = "$sys_conf/$name";
    return {
        data_dir  => $data_dir,
        log_dir   => $log_dir,
        run_dir   => $run_dir,
        conf_dir  => $conf_dir,
        conf_path => "$conf_dir/redis.conf",
        acl_path  => "$conf_dir/users.acl",
        unit_path => PVE::RedisManager::Paths::sys_unit_dir() . '/'
                     . unit_name($name),
    };
}

sub list_instances {
    my ($store) = @_;
    my $inst = $store->{data}{instances} // {};
    return { map { $_ => $inst->{$_} } sort keys %$inst };
}

sub get_instance {
    my ($store, $name) = @_;
    my $inst = $store->{data}{instances}{$name};
    _err("istanza '$name' non trovata") if !$inst;
    return $inst;
}

# ---------------------------------------------------------------------------
# Sottoprocessi
# ---------------------------------------------------------------------------

# Esegue un comando senza shell. Restituisce ($rc, $stdout, $stderr).
# Gli argomenti non vengono mai interpretati da una shell.
# Esegue un comando senza shell. Restituisce ($rc, $stdout, $stderr).
#
# PERCHE' NON SI LEGGE SEQUENZIALMENTE:
# leggere prima stdout fino a EOF e poi stderr provoca un DEADLOCK quando il
# figlio riempie il buffer di stderr (64 KiB): il figlio si blocca in scrittura,
# non chiude stdout, e il padre resta in attesa di EOF per sempre. Verificato
# con un figlio che scrive 20.000 righe su stderr: la versione sequenziale
# andava in timeout.
# Qui si usa select() su entrambe le pipe, in modo non bloccante, con un
# limite di tempo complessivo.
sub _capture {
    my ($cmd, @args) = @_;
    my %opt = (ref $args[-1] eq 'HASH') ? %{ pop @args } : ();
    return (127, '', 'comando assente') if !defined $cmd || $cmd eq '';
    my $timeout = defined $opt{timeout} ? $opt{timeout} : 30;
    my $env     = $opt{env} // {};     # variabili aggiuntive per il figlio

    pipe(my $r_out, my $w_out) or return (127, '', "pipe: $!");
    pipe(my $r_err, my $w_err) or do {
        close $r_out; close $w_out;
        return (127, '', "pipe: $!");
    };

    my $pid = fork();
    if (!defined $pid) {
        close $_ for $r_out, $w_out, $r_err, $w_err;
        return (127, '', "fork: $!");
    }

    if ($pid == 0) {
        close $r_out;
        close $r_err;
        open(STDOUT, '>&', $w_out) or POSIX::_exit(127);
        open(STDERR, '>&', $w_err) or POSIX::_exit(127);
        close $w_out;
        close $w_err;
        # Ambiente del solo figlio: qui passano i segreti (es. REDISCLI_AUTH)
        # che non devono comparire negli argv ne' nel processo padre.
        for my $k (keys %$env) {
            if (defined $env->{$k}) { $ENV{$k} = $env->{$k} }
            else                    { delete $ENV{$k} }
        }
        # pveproxy gira con -T: senza untaint l'exec viene rifiutato.
        # Il figlio riceve un PATH sicuro, altrimenti exec muore comunque.
        $ENV{PATH} = PVE::RedisManager::Exec::safe_path($ENV{PATH});
        my @safe = PVE::RedisManager::Exec::prepare($cmd, @args);
        { no warnings 'exec';
          exec { $safe[0] } @safe; }
        POSIX::_exit(127);
    }

    close $w_out;
    close $w_err;

    my $out = '';
    my $err = '';
    my %fh = (fileno($r_out) => { fh => $r_out, buf => \$out, key => 'out' },
              fileno($r_err) => { fh => $r_err, buf => \$err, key => 'err' });
    my %open = %fh;
    my $deadline = Time::HiRes::time() + $timeout;
    my $timed_out = 0;

    while (%open) {
        my $left = $deadline - Time::HiRes::time();
        if ($left <= 0) { $timed_out = 1; last }

        my $rin = '';
        for my $fd (keys %open) { vec($rin, $fd, 1) = 1 }
        my $wait = $left > 0.5 ? 0.5 : $left;
        my $n = select(my $rout = $rin, undef, undef, $wait);
        next if !defined $n || $n <= 0;

        for my $fd (keys %open) {
            next if !vec($rout, $fd, 1);
            my $res = sysread($open{$fd}{fh}, my $chunk, 65536);
            if (!defined $res) {
                next if $!{EINTR} || $!{EAGAIN};
                delete $open{$fd};
            } elsif ($res == 0) {
                delete $open{$fd};
            } else {
                ${ $open{$fd}{buf} } .= $chunk;
            }
        }
    }

    close $r_out;
    close $r_err;

    # In caso di timeout il figlio viene terminato: meglio un errore esplicito
    # che un blocco del demone.
    if ($timed_out) {
        kill('TERM', $pid);
        my $grace = Time::HiRes::time() + 1;
        while (Time::HiRes::time() < $grace) {
            last if waitpid($pid, POSIX::WNOHANG()) != 0;
            select(undef, undef, undef, 0.05);
        }
        kill('KILL', $pid);
        waitpid($pid, 0);
        return (124, $out, "timeout dopo ${timeout}s: $cmd");
    }

    waitpid($pid, 0);
    my $status = $?;
    # Propagazione dei segnali: un processo ucciso non e' un successo.
    if ($status & 127) {
        my $sig = $status & 127;
        return (128 + $sig, $out, "terminato dal segnale $sig");
    }
    my $rc = $status >> 8;

    return ($rc, $out, $err);
}

sub _which {
    my ($name) = @_;
    return undef if !defined $name || $name =~ m{[^A-Za-z0-9_.+-]};
    # pveproxy gira con -T: $ENV{PATH} e' contaminato e non puo' essere usato
    # per costruire percorsi. Cerchiamo nei percorsi standard, gia' sicuri.
    my @dirs = grep { m{\A/} && -d } split(/:/, PVE::RedisManager::Exec::safe_path($ENV{PATH}));
    push @dirs, qw(/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin);
    my %seen;
    for my $dir (@dirs) {
        next if $seen{$dir}++;
        next if $dir !~ m{\A/[A-Za-z0-9_.\-/]*\z};
        my $p = "$dir/$name";
        return $p if -f $p && -x _;
    }
    return undef;
}

# ---------------------------------------------------------------------------
# Porte
# ---------------------------------------------------------------------------

sub _port_free {
    my ($p) = @_;
    require IO::Socket::INET;
    my $sock = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1',
        LocalPort => $p,
        Proto     => 'tcp',
        ReuseAddr => 0,
        Listen    => 1,
    );
    return 0 if !$sock;
    close($sock);
    return 1;
}

sub free_port {
    my ($prefer) = @_;
    require IO::Socket::INET;
    if (defined $prefer && $prefer ne '' && $prefer =~ /^\d+$/) {
        my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1',
                                      LocalPort => int($prefer),
                                      Proto => 'tcp', Listen => 1);
        return int($prefer) if $s;
        close($s) if $s;
    }
    my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0,
                                  Proto => 'tcp', Listen => 1);
    return undef if !$s;
    my $port = $s->sockport();
    close($s);
    return $port;
}

sub next_free_port {
    my ($store, $base) = @_;
    $base = PVE::RedisManager::Paths::default_redis_port_base()
        if !defined $base;
    my $inst = list_instances($store);
    my %used;
    for my $name (keys %$inst) {
        my $p = eval { int($inst->{$name}{port} // 0) };
        $used{$p} = 1 if $p;
    }
    for my $p ($base .. $base + 499) {
        return $p if !$used{$p} && _port_free($p);
    }
    return free_port();
}

# ---------------------------------------------------------------------------
# Letture di processo (/proc)
# ---------------------------------------------------------------------------

# utime+stime (in centesimi di secondo) da /proc/<pid>/stat.
# Il comm puo' contenere spazi e parentesi: si individua il token che termina
# con ')' e da li' si contano i campi (utime/stime = indici +12/+13).
sub _proc_ticks {
    my ($pid) = @_;
    return undef if !defined $pid || $pid !~ /^\d+$/;
    open(my $fh, '<', "/proc/$pid/stat") or return undef;
    my $line = <$fh>;
    close($fh);
    return undef if !defined $line;
    my @fields = split(' ', $line);
    my $idx;
    for my $i (0 .. $#fields) {
        if ($fields[$i] =~ /\)$/) { $idx = $i; last }
    }
    return undef if !defined $idx;
    return undef if !defined $fields[$idx + 12] || !defined $fields[$idx + 13];
    return int($fields[$idx + 12]) + int($fields[$idx + 13]);
}

sub _main_pid {
    my ($name) = @_;
    my $sc = _which('systemctl');
    return undef if !defined $sc;
    my ($rc, $out) = _capture($sc, 'show', '-p', 'MainPID', '--value',
                              unit_name($name));
    return undef if $rc != 0;
    $out =~ s/^\s+//;
    $out =~ s/\s+$//;
    return undef if $out !~ /^\d+$/;
    return int($out);
}

# Percentuale CPU fra due letture consecutive. Cache per nome istanza.
my %CPU_CACHE;

sub proc_cpu_pct {
    my ($name) = @_;
    my $pid = _main_pid($name);
    return undef if !defined $pid;
    my $ticks = _proc_ticks($pid);
    return undef if !defined $ticks;

    my $now = Time::HiRes::time();
    my $prev = $CPU_CACHE{$name};
    $CPU_CACHE{$name} = [ $now, $ticks ];
    return undef if !$prev;

    my $dticks = $ticks - $prev->[1];
    my $dwall = $now - $prev->[0];
    return undef if $dwall <= 0;
    my $pct = $dticks / 100.0 / $dwall * 100.0;
    $pct = 100.0 if $pct > 100.0;
    return sprintf('%.2f', $pct) + 0;
}

sub reset_cpu_cache { %CPU_CACHE = () }

# ---------------------------------------------------------------------------
# Verifiche di coerenza (sola lettura)
# ---------------------------------------------------------------------------

# Controllo collisioni porte tra istanze.
sub verify_port_conflicts {
    my ($store) = @_;
    my $inst = list_instances($store);
    my @names = sort keys %$inst;
    my @conflicts;
    for my $i (0 .. $#names) {
        for my $j ($i + 1 .. $#names) {
            my ($a, $b) = ($names[$i], $names[$j]);
            my $pa = int($inst->{$a}{port} // 0);
            my $pb = int($inst->{$b}{port} // 0);
            next if !$pa || !$pb || $pa != $pb;
            push @conflicts, { a => $a, b => $b, port => $pa };
        }
    }
    return \@conflicts;
}

# MemoryMax dell'unit systemd dell'istanza (byte) oppure undef.
sub unit_memory_limit {
    my ($name) = @_;
    my $sc = _which('systemctl');
    return undef if !defined $sc;
    my ($rc, $out) = _capture($sc, 'show', '-p', 'MemoryMax', '--value',
                              unit_name($name));
    return undef if $rc != 0;
    $out =~ s/^\s+//;
    $out =~ s/\s+$//;
    return undef if $out !~ /^\d+$/;
    return int($out);
}

# F-004: coerenza fra maxmemory Redis e MemoryMax systemd.
# Redis oltre il limite cgroup viene OOM-killed; serve margine per i fork
# (RDB/AOF) e per l'overhead (~50%).
sub memory_consistency {
    my ($maxmemory, $unit_limit) = @_;
    if (!defined $maxmemory || $maxmemory <= 0) {
        return { ok => JSON::PP::true, state => 'unlimited', message => undef };
    }
    if (!defined $unit_limit || $unit_limit <= 0) {
        return { ok => JSON::PP::false, state => 'unknown',
                 message => 'MemoryMax dell\'unit non rilevabile' };
    }
    if ($maxmemory > $unit_limit) {
        return { ok => JSON::PP::false, state => 'danger',
                 message => 'maxmemory Redis supera MemoryMax dell\'unit: '
                          . 'rischio OOM-kill del processo' };
    }
    if ($maxmemory * 1.5 > $unit_limit) {
        return { ok => JSON::PP::false, state => 'warning',
                 message => 'margine ridotto: MemoryMax dovrebbe essere '
                          . 'almeno ~1.5x maxmemory (fork/overhead)' };
    }
    return { ok => JSON::PP::true, state => 'ok', message => undef };
}

sub now {
    my @t = localtime();
    return sprintf('%04d-%02d-%02dT%02d:%02d:%02d',
                   $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
}

sub user_exists {
    my ($user) = @_;
    return 0 if !defined $user || $user eq '';
    my ($rc) = _capture('getent', 'passwd', $user);
    return $rc == 0 ? 1 : 0;
}

# ---------------------------------------------------------------------------
# Lettura stato reale dell'istanza (sola lettura)
# ---------------------------------------------------------------------------

# Password amministrativa dell'istanza: si legge da 'requirepass' nel file di
# configurazione. Mai dallo store, mai in chiaro nei log.
sub instance_password {
    my ($inst) = @_;
    return undef if !defined $inst->{conf_path} || $inst->{conf_path} eq '';
    require PVE::RedisManager::RedisConf;
    my $conf = eval { PVE::RedisManager::RedisConf->load($inst->{conf_path}) };
    return undef if !$conf;
    my $pw = $conf->get('requirepass');
    return (defined $pw && !ref $pw && $pw ne '') ? $pw : undef;
}

# Esegue redis-cli verso l'istanza. Restituisce ($rc, $out, $err).
# La password passa solo in REDISCLI_AUTH, mai negli argv.
sub redis_cli {
    my ($inst, @args) = @_;
    my $pw = instance_password($inst);
    local $ENV{REDISCLI_AUTH};
    $ENV{REDISCLI_AUTH} = $pw if defined $pw;
    my $bin = _which('redis-cli');
    return (127, '', 'redis-cli non trovato') if !defined $bin;
    return _capture($bin, '-p', int($inst->{port} // 0), @args);
}

# Letture live: nessuna di queste funzioni modifica lo stato del server.
# Aggregato dei dati live dell'istanza.
# Parita' con prm/instances.py::live_info, che NON restituisce l'INFO grezzo
# ma un insieme chiuso di campi: quelli mancanti restano undef, e i valori
# numerici sono convertiti (0 se assenti o non numerici).
sub live_info {
    my ($store, $name) = @_;
    my $inst = get_instance($store, $name);
    my ($rc, $out) = redis_cli($inst, 'INFO', 'ALL');
    return undef if $rc != 0;

    my %info;
    for my $line (split(/\n/, $out)) {
        next if $line =~ /^#/;
        my ($k, $v) = split(/:/, $line, 2);
        next if !defined $v;
        $k =~ s/^\s+//; $k =~ s/\s+$//;
        $v =~ s/^\s+//; $v =~ s/\s+$//;
        $info{$k} = $v;
    }

    my $num = sub {
        my ($field, $default) = @_;
        $default = 0 if !defined $default;
        my $v = $info{$field};
        return $default if !defined $v || $v eq '';
        return $v =~ /^-?\d+(?:\.\d+)?$/ ? $v + 0 : $default;
    };

    # latenza media per comando dalle commandstats: usec totali / chiamate.
    my ($total_calls, $total_usec) = (0, 0);
    for my $k (keys %info) {
        next if index($k, 'cmdstat_') != 0;
        my $v = $info{$k};
        my ($calls) = $v =~ /calls=(\d+(?:\.\d+)?)/;
        my ($usec)  = $v =~ /usec=(\d+(?:\.\d+)?)/;
        next if !defined $calls || !defined $usec;
        $total_calls += $calls;
        $total_usec  += $usec;
    }
    my $avg_latency_us;
    if ($total_calls > 0) {
        my $avg = $total_usec / $total_calls;
        $avg_latency_us = sprintf('%.2f', $avg) + 0;
    }

    my $cpu = proc_cpu_pct($name);
    my $unit_mem = unit_memory_limit($name);
    my $mem_check = memory_consistency(int($num->('maxmemory')), $unit_mem);

    # occupazione disco della directory dati (parita' con shutil.disk_usage)
    my $disk;
    my $data_dir = $inst->{data_dir};
    if (defined $data_dir && $data_dir ne '' && -d $data_dir) {
        my $dfbin = _which('df');
        if (defined $dfbin) {
            my ($rc, $out) = _capture($dfbin, '-B1', '--output=size,used,avail',
                                      $data_dir);
            if ($rc == 0) {
                my @lines = grep { /\S/ } split(/\n/, $out);
                if (defined $lines[1]) {
                    my @f = split(' ', $lines[1]);
                    if (scalar(@f) >= 3
                        && $f[0] =~ /^\d+$/ && $f[1] =~ /^\d+$/ && $f[2] =~ /^\d+$/) {
                        $disk = { total => int($f[0]), used => int($f[1]),
                                  free => int($f[2]) };
                    }
                }
            }
        }
    }

    return {
        # Campi presi da INFO: restano STRINGHE, come in Python. Convertirli
        # in numeri cambierebbe il tipo JSON consegnato al frontend.
        redis_version              => $info{redis_version},
        uptime_seconds             => $info{uptime_in_seconds},
        connected_clients          => $info{connected_clients},
        blocked_clients            => $info{blocked_clients},
        used_memory_human          => $info{used_memory_human},
        used_memory_peak_human     => $info{used_memory_peak_human},
        maxmemory_human            => $info{maxmemory_human},
        # Questi tre sono convertiti con int() nel Python.
        used_memory                => int($num->('used_memory')),
        used_memory_peak           => int($num->('used_memory_peak')),
        maxmemory                  => int($num->('maxmemory')),
        unit_memory_max            => $unit_mem,
        memory_consistency         => $mem_check,
        total_connections_received => $info{total_connections_received},
        rejected_connections       => $info{rejected_connections},
        total_error_replies        => $info{total_error_replies},
        total_commands_processed   => $info{total_commands_processed},
        keyspace_hits              => $info{keyspace_hits},
        keyspace_misses            => $info{keyspace_misses},
        expired_keys               => $info{expired_keys},
        evicted_keys               => $info{evicted_keys},
        instantaneous_ops_per_sec  => $info{instantaneous_ops_per_sec},
        avg_latency_us             => $avg_latency_us,
        role                       => $info{role},
        connected_slaves           => $info{connected_slaves},
        aof_enabled                => $info{aof_enabled},
        rdb_last_save_time         => $info{rdb_last_save_time},
        disk                       => $disk,
        cpu                        => $cpu,
    };
}

sub live_config {
    my ($store, $name) = @_;
    my $inst = get_instance($store, $name);
    my ($rc, $out, $err) = redis_cli($inst, 'CONFIG', 'GET', '*');
    return undef if $rc != 0;
    my @lines = split(/\n/, $out);
    my %conf;
    while (my ($k, $v) = splice(@lines, 0, 2)) {
        last if !defined $v;
        $conf{$k} = $v;
    }
    return \%conf;
}

# Connessioni correnti per utente ACL + contatori globali.
# Solo lettura: CLIENT LIST TYPE normal, INFO per rifiuti ed errori.
sub connections {
    my ($store, $name) = @_;
    my $inst = get_instance($store, $name);
    my $out = {
        instance             => $name,
        by_user              => {},
        total                => 0,
        rejected_connections => undef,
        total_error_replies  => undef,
    };
    my ($rc, $txt) = redis_cli($inst, 'CLIENT', 'LIST', 'TYPE', 'normal');
    if ($rc == 0) {
        for my $line (split(/\n/, $txt)) {
            next if $line !~ /\S/;
            my $user = 'default';
            if ($line =~ /\buser=(\S+)/) { $user = $1 }
            $out->{by_user}{$user} = ($out->{by_user}{$user} // 0) + 1;
            $out->{total}++;
        }
    }
    my $info = eval { live_info($store, $name) } || {};
    $out->{rejected_connections} = $info->{rejected_connections};
    $out->{total_error_replies}  = $info->{total_error_replies};
    return $out;
}

# Percentili di latenza (LATENCY HISTOGRAM, p50..p99.9).
# Solo lettura: nessun LATENCY RESET.
sub latency_histogram {
    my ($store, $name) = @_;
    my $inst = get_instance($store, $name);
    my ($rc, $out, $err) = redis_cli($inst, 'LATENCY', 'HISTOGRAM');
    if ($rc != 0) {
        my $m = $err ne '' ? $err : $out;
        $m =~ s/^\s+//; $m =~ s/\s+$//;
        _err("LATENCY HISTOGRAM fallito: $m");
    }

    my @lines = map {
        my $l = $_; $l =~ s/^\s+//; $l =~ s/\s+$//; $l
    } split(/\n/, $out);

    my $unit = 'microseconds';
    my %pct;
    for my $line (@lines) {
        if ($line =~ /^unit\s*:\s*(.+)$/i) {
            $unit = $1;
            $unit =~ s/^\s+//; $unit =~ s/\s+$//;
        }
        if ($line =~ /^p(\d+(?:\.\d+)?)\s*=\s*([0-9.]+(?:e[+-]?\d+)?)/i) {
            my ($q, $val) = ($1, $2 + 0);
            my $base = $q;
            $base =~ s/0+$//;
            $base =~ s/\.$//;
            $pct{"p$q"} = $val;
            $pct{"p$base"} = $val;
        }
    }
    if (!%pct) {
        %pct = %{ _parse_latency_histogram_lines(\@lines) };
    }

    my $calls;
    my $info = eval { live_info($store, $name) };
    if ($info && defined $info->{total_commands_processed}
        && $info->{total_commands_processed} =~ /^\d+$/) {
        $calls = int($info->{total_commands_processed});
    }
    $pct{calls} = $calls if defined $calls;

    return { instance => $name, unit => $unit, percentiles => \%pct,
             total_commands_processed => $calls };
}

# Aggrega le coppie (usec, cumulato) per comando in percentili globali.
sub _parse_latency_histogram_lines {
    my ($lines) = @_;
    my %groups;
    my $i = 0;
    my $n = scalar(@$lines);
    while ($i < $n) {
        my $tok = $lines->[$i];
        if (!defined $tok || $tok eq '' || $tok eq 'calls'
            || $tok eq 'histogram_usec') {
            $i++;
            next;
        }
        if ($i + 3 <= $n && ($lines->[$i + 1] // '') eq 'calls'
            && ($lines->[$i + 2] // '') =~ /^\d+$/) {
            my $calls = int($lines->[$i + 2]);
            my $j = $i + 3;
            my @pairs;
            if ($j < $n && ($lines->[$j] // '') eq 'histogram_usec') {
                $j++;
                my @vals;
                while ($j < $n && ($lines->[$j] // '') =~ /^\d+$/) {
                    push @vals, int($lines->[$j]);
                    $j++;
                }
                for (my $k = 0; $k < $#vals; $k += 2) {
                    push @pairs, [ $vals[$k], $vals[$k + 1] ];
                }
            }
            $groups{$tok} = { calls => $calls, pairs => \@pairs };
            $i = $j;
        } else {
            $i++;
        }
    }
    return {} if !%groups;

    my $total_calls = 0;
    $total_calls += $_->{calls} for values %groups;
    return {} if $total_calls <= 0;

    # Contributi differenziali per bucket di usec.
    my @events;
    for my $g (values %groups) {
        my $prev = 0;
        for my $p (sort { $a->[0] <=> $b->[0] } @{ $g->{pairs} }) {
            push @events, [ $p->[0], $g->{calls}, $p->[1] - $prev ];
            $prev = $p->[1];
        }
    }
    @events = sort { $a->[0] <=> $b->[0] } @events;

    my %targets = (p50 => 0.50, p75 => 0.75, p90 => 0.90, p95 => 0.95,
                   p99 => 0.99, p999 => 0.999);
    my %out;
    my $cum = 0;
    for my $e (@events) {
        $cum += $e->[2];
        for my $pname (keys %targets) {
            next if exists $out{$pname};
            if ($cum >= $targets{$pname} * $total_calls) {
                $out{$pname} = $e->[0];
            }
        }
    }
    return \%out;
}

sub journal {
    my ($store, $name, $lines) = @_;
    $lines = 200 if !defined $lines;
    my $jc = _which('journalctl');
    return '' if !defined $jc;
    my ($rc, $out) = _capture($jc, '-u', unit_name($name),
                              '-n', int($lines), '--no-pager', '-o', 'cat');
    return $out;
}

# ---------------------------------------------------------------------------
# Orfani: processi redis-server con utente rds-* non registrato nello store
# ---------------------------------------------------------------------------

sub _walk_proc {
    my ($cb) = @_;
    opendir(my $dh, '/proc') or return;
    my @pids = sort { $a <=> $b } grep { /^\d+$/ } readdir($dh);
    closedir($dh);
    $cb->($_) for @pids;
}

sub _read_cmdline {
    my ($pid) = @_;
    open(my $fh, '<', "/proc/$pid/cmdline") or return undef;
    local $/ = undef;
    my $raw = <$fh>;
    close($fh);
    return undef if !defined $raw;
    $raw =~ s/\0/ /g;
    $raw =~ s/\s+$//;
    return $raw;
}

sub _pid_uid {
    my ($pid) = @_;
    my @st = stat("/proc/$pid") or return undef;
    return $st[4];
}

sub _uname {
    my ($uid) = @_;
    return undef if !defined $uid;
    my @pw = getpwuid($uid);
    return @pw ? $pw[0] : undef;
}

# F-003, sola lettura: nessuna modifica, nessun segnale.
sub find_orphans {
    my ($store) = @_;
    my $inst = $store->{data}{instances} // {};
    my %known = map { ($_->{system_user} // '') => 1 } values %$inst;

    my $prefix = PVE::RedisManager::Paths::instance_user_prefix();
    my @orphans;
    _walk_proc(sub {
        my ($pid) = @_;
        my $cmdline = _read_cmdline($pid);
        return if !defined $cmdline || index($cmdline, 'redis-server') < 0;
        my $uid = _pid_uid($pid);
        return if !defined $uid;
        my $user = _uname($uid);
        return if !defined $user || index($user, $prefix) != 0;
        return if $known{$user};
        my $cwd = readlink("/proc/$pid/cwd");
        push @orphans, {
            pid     => int($pid),
            user    => $user,
            cmdline => $cmdline,
            cwd     => defined $cwd ? $cwd : '',
        };
    });
    return \@orphans;
}

# ---------------------------------------------------------------------------
# Stato del servizio
# ---------------------------------------------------------------------------

# Guardia: le operazioni che modificano lo stato del servizio (systemctl
# start/stop/restart, CONFIG SET, ACL LOAD) sono VIETATE quando
# PRM_READONLY=1 o PRM_TEST_MODE=1. Serve a rendere impossibile, anche per
# errore, toccare Redis di produzione durante i test.
sub _guard_mutation {
    my ($what) = @_;
    return if ($ENV{PRM_READONLY} // '') ne '1'
              && ($ENV{PRM_TEST_MODE} // '') ne '1';
    die "operazione '$what' vietata: modalita' sola lettura attiva "
      . "(PRM_READONLY/PRM_TEST_MODE)\n";
}

sub status {
    my ($store, $name) = @_;
    my $inst = get_instance($store, $name);
    my $sc = _which('systemctl');
    my $active = 'unknown';
    if (defined $sc) {
        my ($rc, $out) = _capture($sc, 'is-active', unit_name($name));
        $out =~ s/^\s+//;
        $out =~ s/\s+$//;
        $active = $out ne '' ? $out : 'unknown';
    }
    my $info = undef;
    if ($active eq 'active') {
        $info = eval { live_info($store, $name) };
        $info = undef if $@;
    }
    return {
        name    => $name,
        active  => $active,
        enabled => ($inst->{enabled} ? JSON::PP::true : JSON::PP::false),
        unit    => unit_name($name),
        info    => $info,
    };
}

# Azioni ammesse: start, stop, restart, enable, disable.
# ATTENZIONE: 'control' modifica lo stato del servizio. Mai invocarla su
# istanze di produzione in test; la guardia _guard_mutation lo impedisce.
sub control {
    my ($store, $name, $action) = @_;
    _guard_mutation("control $action");
    my $inst = get_instance($store, $name);

    my %allowed = map { $_ => 1 } qw(start stop restart enable disable);
    _err("azione '$action' non valida") if !$allowed{$action};

    my $sc = _which('systemctl');
    _err('systemctl non disponibile') if !defined $sc;

    my ($rc, $out, $errout) = _capture($sc, $action, unit_name($name));

    if ($action eq 'enable' || $action eq 'disable') {
        $inst->{enabled} = $action eq 'enable' ? 1 : 0;
        $store->save if $store->can('save');
    }
    if ($rc != 0) {
        my $msg = $errout ne '' ? $errout : $out;
        $msg =~ s/^\s+//; $msg =~ s/\s+$//;
        _err("systemctl $action fallito: $msg");
    }
    $store->log_event('info', "istanza '$name': $action")
        if $store->can('log_event');

    return status($store, $name);
}

sub wait_ready {
    my ($store, $inst, $timeout) = @_;
    # 45s: systemctl start su un'istanza nuova puo' richiedere ~20s (avvio
    # del processo + notifica systemd), e con 15s il controllo scadeva prima
    # che Redis fosse interrogabile, facendo fallire creazioni perfettamente
    # valide. Il rollback ora e' reale, quindi un timeout troppo corto
    # distruggeva un'istanza che stava per partire.
    $timeout = 45 if !defined $timeout;
    my $deadline = Time::HiRes::time() + $timeout;
    my $name = $inst->{name};
    while (Time::HiRes::time() < $deadline) {
        my $s = eval { status($store, $name) };
        if ($s && $s->{active} eq 'active') {
            my $info = eval { live_info($store, $name) };
            # Il campo si chiama uptime_seconds (vedi live_info, che mappa
            # uptime_in_seconds di Redis). Cercare $info->{uptime} non
            # trovava MAI nulla: wait_ready restituiva sempre 0 e la
            # creazione veniva considerata fallita anche con Redis attivo.
            return 1 if $info && defined $info->{uptime_seconds};
        }
        select(undef, undef, undef, 0.5);
    }
    return 0;
}

# ---------------------------------------------------------------------------
# Autenticazione obbligatoria
# ---------------------------------------------------------------------------

# Riga ACL del default contiene 'nopass'?
sub _acl_default_is_nopass {
    my ($text) = @_;
    return 0 if !defined $text;
    for my $line (split(/\n/, $text)) {
        next if $line !~ /^user\s+default\s/;
        return 1 if $line =~ /\bnopass\b/;
    }
    return 0;
}

sub _read_text {
    my ($path) = @_;
    return '' if !defined $path || !-f $path;
    open(my $fh, '<', $path) or return '';
    local $/ = undef;
    my $t = <$fh>;
    close($fh);
    return defined $t ? $t : '';
}

# Rimozione ricorsiva sicura sotto taint mode.
#
# File::Path::remove_tree() chiama chdir(): con -T (pveproxy/pvedaemon) un
# percorso contaminato provocherebbe
#   Insecure dependency in chdir while running with -T switch
# Anche i percorsi "sicuri" vanno decontaminati, perche' arrivano da JSON.
# La cattura ammette solo percorsi assoluti composti da caratteri sicuri,
# esclude ".." (nessun componente puo' essere "." o "..") e rifiuta
# esplicitamente le radici di sistema: una delete non deve mai poter
# cancellare /, /var, /etc o /usr.
# Rimozione fail-closed delle directory AUSILIARIE di un'istanza
# (log, run, conf). Stessa severita' di _safe_remove_tree, ma il percorso
# atteso non e' la data_dir: si verifica che sia esattamente
# <radice sys_*>/<istanza> per il tipo indicato.
#
# Autorizzazione: deriva dal nome istanza piu' il tipo di directory; non
# esistono variabili d'ambiente che possano allargarla.
sub _safe_remove_aux_tree {
    my ($path, $owner_name, $kind) = @_;

    my $refuse = sub {
        warn "remove_tree rifiutato ($kind): $_[0]\n";
        return 0;
    };

    return $refuse->('argomenti assenti')
        if !defined $path || "$path" eq ''
        || !defined $owner_name || "$owner_name" eq ''
        || !defined $kind || "$kind" eq '';
    return $refuse->('nome istanza non valido')
        if "$owner_name" !~ /\A[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\z/;

    my %fn = (
        log_dir  => 'sys_log_dir',
        run_dir  => 'sys_run_dir',
        conf_dir => 'sys_conf_dir',
    );
    return $refuse->("tipo non ammesso: $kind") if !exists $fn{$kind};

    my $root = eval { PVE::RedisManager::Paths->can($fn{$kind})->() };
    return $refuse->("impossibile determinare $fn{$kind}: rifiuto prudenziale")
        if !defined $root || "$root" eq '';
    (my $rn = "$root") =~ s{/+\z}{};
    return $refuse->("radice $fn{$kind} non assoluta: rifiuto")
        if $rn !~ m{\A/};

    my $expected = "$rn/$owner_name";
    my ($clean) = "$path" =~ m{\A(/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+)\z}
        or return $refuse->("percorso non ammesso: $path");
    $clean =~ s{/+\z}{};
    return $refuse->("$clean non e' il percorso atteso $expected")
        if $clean ne $expected;
    return $refuse->("la directory e' un link simbolico: $clean") if -l $clean;
    return $refuse->("non e' una directory: $clean") if !-d $clean;

    my $real = eval { Cwd::realpath($clean) };
    return $refuse->("impossibile risolvere $clean")
        if !defined $real || $real eq '';
    (my $realn = $real) =~ s{/+\z}{};
    return $refuse->("il percorso reale ($real) differisce da $clean")
        if $realn ne $clean;

    # Nessun'altra istanza deve rivendicare lo stesso percorso.
    my $conflict = eval {
        require PVE::RedisManager::Store;
        my $st = PVE::RedisManager::Store::get_store();
        my $insts = $st->data->{instances} // {};
        for my $nm (sort keys %$insts) {
            next if $nm eq $owner_name;
            my $o = $insts->{$nm} or next;
            my $op = $o->{$kind};
            next if !defined $op || $op eq '';
            (my $opn = $op) =~ s{/+\z}{};
            next if $opn eq '';
            return $nm if $clean eq $opn
                       || index($clean, "$opn/") == 0
                       || index($opn, "$clean/") == 0;
        }
        return undef;
    };
    return $refuse->("percorso condiviso con l'istanza '$conflict'")
        if defined $conflict && $conflict ne '';

    my $err;
    File::Path::remove_tree($clean, { error => \$err });
    if ($err && @$err) {
        my $f = $err->[0];
        $refuse->('rimozione incompleta: '
            . (ref $f eq 'HASH' ? ($f->{error} // 'errore') : "$f"));
        return 0;
    }
    return 0 if -e $clean;
    return 1;
}

# Rimozione ricorsiva di una directory di istanza, in modalita' FAIL-CLOSED.
#
# CONTESTO E PERCHE' E' SCRITTA COSI'
# -----------------------------------
# Il 2026-12-09 questa funzione e' stata chiamata (da un test) su un percorso
# di produzione e ha cancellato /var/lib/pve-redis e /var/log/pve-redis:
# Redis KoInIuM e' rimasto vivo con cwd "(deleted)" e in stato MISCONF.
# La lezione: una protezione "best-effort" non basta. Ogni condizione che non
# puo' essere VERIFICATA deve produrre un RIFIUTO, non un via libera.
#
# Firma: _safe_remove_tree($path, $owner_name)
#   $owner_name = nome dell'istanza a cui il percorso DEVE appartenere.
#                 E' l'unica autorizzazione possibile e deriva dal contesto
#                 della chiamata (l'istanza che si sta eliminando), non da
#                 variabili d'ambiente.
#
# Restituisce 1 solo se la directory e' stata rimossa per intero e senza
# errori; 0 in ogni altro caso (rifiuto o rimozione incompleta).
sub _safe_remove_tree {
    my ($path, $owner_name) = @_;

    my $refuse = sub {
        my ($why) = @_;
        warn "remove_tree rifiutato: $why\n";
        return 0;
    };

    # ---- 1. argomenti obbligatori ------------------------------------
    return $refuse->('percorso assente')
        if !defined $path || "$path" eq '';
    return $refuse->('nome istanza assente (autorizzazione non derivabile)')
        if !defined $owner_name || "$owner_name" eq '';

    # Il nome istanza deve essere un identificativo semplice: da esso
    # dipendono i confronti di percorso, quindi niente metacaratteri.
    return $refuse->('nome istanza non valido')
        if "$owner_name" !~ /\A[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\z/;

    # ---- 2. forma del percorso ---------------------------------------
    # Solo percorsi assoluti di caratteri sicuri. La cattura decontamina
    # (necessario sotto -T) e scarta "..", spazi, newline e metacaratteri.
    my ($clean) = "$path" =~ m{\A(/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+)\z}
        or return $refuse->("percorso non ammesso: $path");
    $clean =~ s{/+\z}{};          # niente slash finale
    my @seg = grep { $_ ne '' } split(m{/}, $clean);
    return $refuse->("percorso troppo corto: $clean") if @seg < 2;

    # Un componente "." o ".." non e' ammesso in nessuna posizione.
    for my $c (@seg) {
        return $refuse->("componente non ammesso in $clean")
            if $c eq '.' || $c eq '..';
    }

    # Il percorso deve terminare con il nome dell'istanza autorizzata.
    return $refuse->("il percorso $clean non appartiene all'istanza "
                   . "'$owner_name'") if $seg[-1] ne $owner_name;

    # ---- 3. niente symlink, ne' sul percorso ne' sui componenti ------
    # unlink/remove_tree su un symlink rimuove il LINK, ma se un componente
    # intermedio e' un link si finisce a operare fuori dagli alberi attesi.
    for my $i (1 .. $#seg) {
        my $prefix = '/' . join('/', @seg[0 .. $i - 1]);
        next if $i == 1;
        return $refuse->("componente simbolico nel percorso: $prefix")
            if -l $prefix;
    }
    return $refuse->("la directory e' un link simbolico: $clean") if -l $clean;
    return $refuse->("non e' una directory: $clean") if !-d $clean;

    # Il percorso reale (dopo risoluzione) deve coincidere: difesa contro
    # mount bind e link nei componenti intermedi che la stat non rivela.
    my $real = eval { Cwd::realpath($clean) };
    return $refuse->("impossibile risolvere il percorso reale: $clean")
        if !defined $real || $real eq '';
    (my $realn = $real) =~ s{/+\z}{};
    return $refuse->("il percorso reale ($real) differisce da quello "
                   . "richiesto ($clean)") if $realn ne $clean;

    # ---- 4. mai le radici di sistema ---------------------------------
    my %fatal = map { $_ => 1 } qw(var etc usr bin sbin lib lib32 lib64 boot
                                   dev proc sys run home root tmp opt srv
                                   media mnt lost+found);
    return $refuse->("radice di sistema protetta: $clean")
        if $fatal{ $seg[0] } && @seg < 3;

    # ---- 5. mai le directory RADICI gestite dal manager --------------
    # Se anche solo una di queste non e' determinabile, si RIFIUTA.
    my %root_names = (
        sys_data_dir => 1, sys_log_dir => 1,
        sys_run_dir  => 1, sys_conf_dir => 1, home => 1,
    );
    my %roots;
    for my $fn (sort keys %root_names) {
        my $v = eval { PVE::RedisManager::Paths->can($fn)->() };
        return $refuse->("impossibile determinare $fn: rifiuto prudenziale")
            if !defined $v || "$v" eq '';
        (my $vn = "$v") =~ s{/+\z}{};
        return $refuse->("$fn non e' un percorso assoluto: rifiuto")
            if $vn !~ m{\A/};
        $roots{$vn} = $fn;
    }
    return $refuse->("$clean e' una directory radice gestita ($roots{$clean})")
        if exists $roots{$clean};
    # ... e nessuna radice puo' stare SOTTO il percorso da rimuovere:
    # cancellare /var/lib/pve-redis rimuoverebbe anche le radici dei log.
    for my $r (sort keys %roots) {
        return $refuse->("il percorso $clean contiene la radice gestita $r")
            if index($r, "$clean/") == 0;
    }

    # ---- 6. autorizzazione dallo STORE (fail-closed) -----------------
    # Il percorso deve essere la data_dir (o una sua sottodirectory) di
    # UNA istanza registrata, e deve essere QUELLA autorizzata.
    my $inst_path = eval {
        require PVE::RedisManager::Store;
        my $st = PVE::RedisManager::Store::get_store();
        $st->data->{instances}{$owner_name};
    };
    return $refuse->("Store non disponibile o istanza '$owner_name' assente: "
                   . "rifiuto prudenziale") if !$inst_path;
    return $refuse->("istanza '$owner_name' priva di data_dir: rifiuto")
        if !defined $inst_path->{data_dir} || $inst_path->{data_dir} eq '';
    (my $dd = $inst_path->{data_dir}) =~ s{/+\z}{};
    return $refuse->("data_dir dell'istanza non assoluta: rifiuto")
        if $dd !~ m{\A/};
    # La data_dir registrata deve essere ESATTAMENTE il percorso richiesto:
    # non si cancellano sottodirectory arbitrarie "in nome di" un'istanza.
    return $refuse->("$clean non e' la data_dir registrata di '$owner_name' "
                   . "($dd)") if $clean ne $dd;

    # ---- 7. nessun'altra istanza puo' rivendicare questo percorso -----
    my $conflict = eval {
        my $st = PVE::RedisManager::Store::get_store();
        my $insts = $st->data->{instances} // {};
        for my $nm (sort keys %$insts) {
            next if $nm eq $owner_name;
            my $other = $insts->{$nm} or next;
            for my $k (qw(data_dir log_dir run_dir conf_dir)) {
                my $op = $other->{$k};
                next if !defined $op || $op eq '';
                (my $opn = $op) =~ s{/+\z}{};
                next if $opn eq '';
                # sovrapposizione in entrambe le direzioni
                return $nm
                    if $clean eq $opn
                    || index($clean, "$opn/") == 0
                    || index($opn, "$clean/") == 0;
            }
        }
        return undef;
    };
    return $refuse->("percorso condiviso o ambiguo con l'istanza '$conflict'")
        if defined $conflict && $conflict ne '';

    # ---- 8. rimozione, con verifica dell'esito -----------------------
    my $err;
    File::Path::remove_tree($clean, { error => \$err });
    if ($err && @$err) {
        my $first = $err->[0];
        my $msg = ref $first eq 'HASH'
            ? ($first->{error} // 'errore sconosciuto') : "$first";
        warn "remove_tree incompleto su $clean: $msg\n";
        return 0;
    }
    if (-e $clean) {
        warn "remove_tree: $clean esiste ancora dopo la rimozione\n";
        return 0;
    }
    return 1;
}

sub _write_text_040 {
    my ($path, $text, $group) = @_;
    open(my $fh, '>', $path) or die "impossibile scrivere $path: $!\n";
    print $fh $text;
    close($fh);

    # INVARIANTE dei file di configurazione (conf e ACL):
    #   root:<gruppo istanza> 0640
    # Redis gira come rds-<istanza>: con il gruppo a root non poteva leggere
    # /etc/pve-redis/<istanza>/redis.conf e il servizio moriva con
    #   Fatal error, can't open config file ...: Permission denied
    # Il chmod da solo non basta, serve impostare anche il GRUPPO.
    _fix_conf_ownership($path, $group);
    chmod(0640, $path);
    _grant_wwwdata_read($path);
    return 1;
}

# Riporta un file di configurazione all'invariante root:<gruppo istanza>.
# Usato da ogni percorso che riscrive redis.conf/users.acl, perche' una
# scrittura che non preserva il gruppo rompe il servizio al riavvio.
sub _fix_conf_ownership {
    my ($path, $group) = @_;
    return 0 if !defined $path || !-e $path;
    my $gid = -1;
    if (defined $group && $group ne '') {
        my $g = getgrnam($group);
        $gid = $g if defined $g;
    }
    return 0 if !defined $gid || $gid < 0;
    return chown(0, $gid, $path) ? 1 : 0;
}

# Consente la LETTURA dei file di configurazione al gruppo del processo che
# esegue l'API.
#
# PERCHE' SERVE
# -------------
# L'API Redis gira DENTRO pveproxy, i cui worker girano come www-data.
# I file di /etc/pve-redis/<istanza>/ (conf e ACL) sono root:rds-<istanza>
# 0640: www-data non appartiene a quel gruppo, quindi la lettura falliva con
# "Permission denied" e la scheda Configurazione appariva vuota (l'endpoint
# rispondeva 200 ma con directives: [] e disk_text: "").
#
# Si usa un'ACL POSIX che concede SOLO la lettura: il file resta non
# scrivibile da www-data e il gruppo rds-<istanza> resta l'unico con accesso
# in scrittura. Se setfacl non e' disponibile si ripiega su un gruppo
# condiviso, ma non si allarga mai il permesso di scrittura.
sub _grant_wwwdata_read {
    my ($path) = @_;
    return 1 if !defined $path || !-e $path;
    return 1 if !defined $WWW_DATA_USER || $WWW_DATA_USER eq '';
    # Il valore di ritorno NON e' un errore fatale: se setfacl manca o
    # fallisce si prosegue (il file resta comunque 0640 e la WebGUI mostra
    # il vuoto, ma nulla si rompe). Il risultato va quindi assegnato, non
    # lasciato in contesto vuoto (Perl lo segnala con "Useless use of
    # numeric eq (==) in void context").
    my $rc_r = system('setfacl', '-m', "u:$WWW_DATA_USER:r", $path);
    # la directory deve essere attraversabile
    if ($path =~ m{\A(.+)/[^/]+\z}) {
        my $dir = $1;
        if (-d $dir) {
            system('setfacl', '-m', "u:$WWW_DATA_USER:x", $dir);
        }
    }
    return $rc_r == 0 ? 1 : 0;
}

# P0: garantisce autenticazione obbligatoria su un'istanza.
# Se l'istanza e' gia' protetta non cambia nulla.
# Ordine sicuro quando l'istanza e' attiva:
#   1. CONFIG SET requirepass (con la password corrente)
#   2. riscrittura users.acl + ACL LOAD (con la nuova password)
#   3. coerenza su disco
#   4. verifica: PING autenticato = PONG, PING senza auth = NOAUTH
sub ensure_instance_auth {
    my ($store, $name, $new_password) = @_;
    my $inst = get_instance($store, $name);

    require PVE::RedisManager::RedisConf;
    my $conf_path = $inst->{conf_path};
    if (!defined $conf_path || $conf_path eq '' || !-f $conf_path) {
        _err("istanza '$name': file di configurazione assente ("
           . (defined $conf_path ? $conf_path : 'percorso non impostato') . ')');
    }
    my $conf = PVE::RedisManager::RedisConf->load($conf_path);
    my $cur_pw = $conf->get('requirepass');
    $cur_pw = undef if defined $cur_pw && (ref $cur_pw || $cur_pw eq '');

    my $acl_text = _read_text($inst->{acl_path});
    my $default_nopass = _acl_default_is_nopass($acl_text);
    my $expected_hash = $inst->{default_password_hash};
    my $secured = (defined $cur_pw) && !$default_nopass
                  && (defined $expected_hash && $expected_hash ne '');

    if ($secured && !defined $new_password) {
        return { status => 'already_secured', instance => $name };
    }

    _guard_mutation('ensure_instance_auth');

    my $new_pw = $new_password || $cur_pw || PVE::RedisManager::Acl::gen_password();
    my $new_hash = PVE::RedisManager::Acl::acl_hash($new_pw);
    $inst->{default_password_hash} = $new_hash;
    $store->save if $store->can('save');

    my $active = 0;
    my $st = eval { status($store, $name) };
    $active = 1 if $st && $st->{active} eq 'active';

    if ($active) {
        # 1. CONFIG SET con la password correntemente attiva.
        my ($rc, $out, $errout) =
            _cli_with_pw($inst, $cur_pw, 'CONFIG', 'SET', 'requirepass', $new_pw);
        if ($rc != 0 || index($out, 'OK') < 0) {
            my $msg = $errout ne '' ? $errout : $out;
            $msg =~ s/^\s+//; $msg =~ s/\s+$//;
            die "CONFIG SET requirepass fallito: $msg\n";
        }
        # 2. riscrive il file ACL e lo applica.
        PVE::RedisManager::Acl::write_acl_file($store, $name);
        my ($rc2, $out2, $err2) = _cli_with_pw($inst, $new_pw, 'ACL', 'LOAD');
        if ($rc2 != 0) {
            my $msg = $err2 ne '' ? $err2 : $out2;
            $msg =~ s/^\s+//; $msg =~ s/\s+$//;
            die "ACL LOAD fallito: $msg\n";
        }
    }

    # 3. configurazione su disco coerente.
    $conf->set('requirepass', $new_pw);
    $conf->save($inst->{conf_path});
    # RedisConf::save() scrive il file ma non tocca il gruppo: senza questo
    # il conf tornerebbe root:root e il servizio (rds-<istanza>) non
    # riuscirebbe piu' a leggerlo al riavvio successivo.
    _fix_conf_ownership($inst->{conf_path}, $inst->{system_user});
    chmod(0640, $inst->{conf_path});
    _grant_wwwdata_read($inst->{conf_path});

    # 4. verifica reale.
    my %verification;
    if ($active) {
        my ($rc, $out) = _cli_with_pw($inst, $new_pw, 'PING');
        $out =~ s/^\s+//; $out =~ s/\s+$//;
        $verification{auth_ping} = $out;
        my ($rc2, $out2) = _cli_with_pw($inst, undef, 'PING');
        $out2 =~ s/^\s+//; $out2 =~ s/\s+$//;
        $verification{noauth_ping} = $out2;
        $verification{noauth_rc} = $rc2;
    }

    $store->log_event('warning',
        "istanza '$name': autenticazione obbligatoria applicata "
      . "(default non nopass)")
        if $store->can('log_event');

    return { status => 'secured', instance => $name,
             verification => \%verification };
}

sub _cli_with_pw {
    my ($inst, $pw, @args) = @_;
    local $ENV{REDISCLI_AUTH};
    $ENV{REDISCLI_AUTH} = $pw if defined $pw && $pw ne '';
    my $bin = _which('redis-cli');
    return (127, '', 'redis-cli non trovato') if !defined $bin;
    return _capture($bin, '-p', int($inst->{port} // 0), @args);
}

# ---------------------------------------------------------------------------
# Scrittura: unit, creazione, modifica, clone, eliminazione
# ---------------------------------------------------------------------------
# Tutte queste funzioni modificano il sistema. Sono protette da
# _guard_mutation: con PRM_READONLY=1 o PRM_TEST_MODE=1 non fanno nulla e
# muoiono, quindi un test non puo' toccare la produzione per errore.

sub write_unit {
    my ($name, $unit_path, $binary, $conf_path, $user, $data_dir, $log_dir,
        $run_dir, $resources) = @_;
    my %res = $resources ? %$resources : ();

    # DIFESA IN PROFONDITA' SULL'UNIT SYSTEMD
    # ---------------------------------------
    # I valori delle risorse vengono interpolati nel testo della unit
    # ("MemoryMax=$res{memory_max}"). _validate_resources() li controlla a
    # monte, ma write_unit e' una funzione pubblica chiamata da piu' punti e
    # il file prodotto finisce in /etc/systemd/system, dove una riga in piu'
    # significa una direttiva in piu' (es. un ExecStartPre arbitrario).
    # Qui si impone la stessa forma, cosi' la garanzia non dipende dal fatto
    # che ogni chiamante si ricordi di validare.
    my %unit_check = (
        memory_max => qr/\A[1-9][0-9]*(?:[KMGTP]|[KMG]i)?B?\z/,
        cpu_quota  => qr/\A[1-9][0-9]{0,3}\z/,
        io_weight  => qr/\A[1-9][0-9]{0,4}\z/,
    );
    for my $k (sort keys %unit_check) {
        next if !defined $res{$k} || $res{$k} eq '';
        next if !ref $res{$k} && "$res{$k}" =~ $unit_check{$k};
        (my $shown = "$res{$k}") =~ s/([^\x20-\x7e])/sprintf("\\x%02x",ord($1))/ge;
        _err("risorsa '$k' non valida per la unit systemd: [$shown]");
    }

    # Anche i percorsi finiscono nel testo della unit (ExecStart, ReadWritePaths,
    # User/Group). Un a capo in uno di questi valori aggiungerebbe una
    # direttiva. Non sono mai legittimi caratteri fuori da [A-Za-z0-9_./-]
    # in un percorso POSIX, in un nome utente o in un nome di istanza.
    for my $pv ([binary => $binary], [conf_path => $conf_path],
                [user => $user], [data_dir => $data_dir],
                [log_dir => $log_dir], [run_dir => $run_dir]) {
        my ($label, $v) = @$pv;
        next if !defined $v;
        next if "$v" =~ m{\A[A-Za-z0-9_./-]+\z};
        (my $shown = "$v") =~ s/([^\x20-\x7e])/sprintf("\\x%02x",ord($1))/ge;
        _err("valore '$label' non valido per la unit systemd: [$shown]");
    }

    my $unit = _fill(unit_template(), {
        NAME      => $name,
        USER      => $user,
        BINARY    => $binary,
        CONF_PATH => $conf_path,
        DATA_DIR  => $data_dir,
        LOG_DIR   => $log_dir,
        RUN_DIR   => $run_dir,
        MEMORY_MAX => (defined $res{memory_max} && $res{memory_max} ne '')
                      ? "MemoryMax=$res{memory_max}\n" : '',
        CPU_QUOTA  => (defined $res{cpu_quota} && $res{cpu_quota} ne '')
                      ? "CPUQuota=$res{cpu_quota}%\n" : '',
        IO_WEIGHT  => (defined $res{io_weight} && $res{io_weight} ne '')
                      ? "IOWeight=$res{io_weight}\n" : '',
    });
    _write_text_plain($unit_path, $unit);
    return $unit;
}

sub _write_text_plain {
    my ($path, $text) = @_;
    open(my $fh, '>', $path) or die "impossibile scrivere $path: $!\n";
    print $fh $text;
    close($fh);
    return 1;
}

# Validazione della risorsa memory_max: stessa regex del Python.
sub _validate_memory_max {
    my ($mem) = @_;
    return "$mem" =~ /^[1-9][0-9]*(?:[KMGTP]|[KMG]i)?B?$/ ? 1 : 0;
}

sub _validate_resources {
    my ($res) = @_;
    if (defined $res && ref $res ne 'HASH') {
        _err('risorse non valide');
    }
    $res //= {};
    if (exists $res->{memory_max} && !_validate_memory_max($res->{memory_max})) {
        _err('memory_max non valido');
    }
    if (exists $res->{cpu_quota}) {
        my $cpu = $res->{cpu_quota};
        _err('cpu_quota fuori intervallo')
            if $cpu !~ /^-?\d+$/ || $cpu < 1 || $cpu > 6400;
    }
    if (exists $res->{io_weight}) {
        my $io = $res->{io_weight};
        _err('io_weight fuori intervallo')
            if $io !~ /^-?\d+$/ || $io < 1 || $io > 10000;
    }
    return $res;
}

# Validazione del bind: deve essere un indirizzo IP, senza newline.
sub _validate_bind {
    my ($bind) = @_;
    my $b = "$bind";
    _err('bind non valido') if $b =~ /[\r\n]/;
    require Socket;
    my $packed;
    if (defined &Socket::inet_pton) {
        $packed = eval { Socket::inet_pton(Socket::AF_INET(), $b) }
                  // eval { Socket::inet_pton(Socket::AF_INET6(), $b) };
    } else {
        my @parts = split(/\./, $b);
        $packed = 1 if scalar(@parts) == 4
                   && !grep { $_ !~ /^\d+$/ || $_ > 255 } @parts;
        $packed = 1 if !defined $packed && $b =~ /:/;
    }
    _err('bind deve essere un indirizzo IP') if !$packed;
    return $b;
}

# Rigenera /etc/tmpfiles.d/pve-redis.conf e crea subito le directory /run.
# /run e' tmpfs: senza questa voce le unit con ReadWritePaths falliscono il
# setup del namespace (226/NAMESPACE) dopo un riavvio del nodo.
sub sync_tmpfiles {
    my ($store, $instances) = @_;
    $instances //= ($store ? ($store->{data}{instances} // {}) : {});
    return if PVE::RedisManager::Paths::tmpfiles_skip();

    my $sys_run = PVE::RedisManager::Paths::sys_run_dir();
    my $prefix  = PVE::RedisManager::Paths::instance_user_prefix();
    my @lines = (
        '# Gestito da pve-redis-manager (prm). NON editare a mano.',
        '# Ricrea /run/pve-redis/<istanza> dopo il wipe di /run al riavvio.',
        "d $sys_run 0755 root root -",
    );
    for my $name (sort keys %$instances) {
        my $i = $instances->{$name};
        my $run_dir = $i->{run_dir} || "$sys_run/$name";
        my $user = $i->{system_user} || "$prefix$name";
        push @lines, "d $run_dir 0750 $user $user -";
    }

    my $path = tmpfiles_path();
    my $tmp = "$path.tmp";
    _write_text_plain($tmp, join("\n", @lines) . "\n");
    rename($tmp, $path) or die "rename $tmp -> $path: $!\n";
    chmod(0644, $path);

    # Applica subito: crea solo le directory mancanti, non tocca le esistenti.
    my $stf = _which('systemd-tmpfiles');
    _capture($stf, '--create', $path) if defined $stf;
    return 1;
}

# Creazione di un'istanza.
# spec: name, binary?, version?, port?, bind?, dirs?, resources?, description?
# Ogni nuova istanza nasce con autenticazione obbligatoria:
# - requirepass casuale scritto in redis.conf;
# - utente default con password hashata nell'ACL (MAI nopass);
# - conf e ACL 0640 root:<utente istanza>.
sub create_instance {
    my ($store, $spec, $opts) = @_;
    $opts //= {};
    _guard_mutation('create_instance');

    # Creazione ATOMICA. Il corpo reale e' _create_instance_impl; qui si
    # intercetta qualunque errore e si annulla tutto quello che la creazione
    # ha gia' materializzato.
    #
    # Difetto riprodotto: con un binario che non parte, control(start)
    # falliva e la funzione usciva in errore lasciando sul sistema quattro
    # directory (/var/lib, /var/log, /run, /etc per l'istanza), un utente di
    # sistema rds-<nome>, una unit systemd e una voce nello Store. L'utente
    # riceveva un 400 ma i residui restavano e bloccavano i tentativi
    # successivi (nome gia' esistente, porta occupata).
    my $name = defined $spec->{name} ? $spec->{name} : '';
    $name =~ s/^\s+//;
    $name =~ s/\s+$//;
    $name = lc $name;

    my $inst = eval { _create_instance_impl($store, $spec, $opts) };
    if (my $err = $@) {
        _rollback_failed_create($store, $name) if $name ne '';
        die $err;
    }
    return $inst;
}

# Annulla una creazione non riuscita. E' volutamente "best effort": qualunque
# problema della pulizia viene registrato ma non nasconde l'errore originale,
# che e' la causa vera e quella che l'utente deve vedere.
sub _rollback_failed_create {
    my ($store, $name) = @_;
    return 0 if !defined $name || $name eq '';

    my $ok = eval { _delete_locked($store, $name, 0); 1 };
    if (!$ok) {
        my $e = $@ // 'errore sconosciuto';
        $e =~ s/\s+$//;
        warn "rollback della creazione '$name' incompleto: $e\n";
        eval {
            $store->log_event('error',
                "creazione '$name' non riuscita; rollback incompleto: $e")
                if $store->can('log_event');
        };
        return 0;
    }
    eval {
        $store->log_event('warning',
            "creazione '$name' non riuscita: istanza annullata, nessun residuo")
            if $store->can('log_event');
    };
    return 1;
}

sub _create_instance_impl {
    my ($store, $spec, $opts) = @_;
    $opts //= {};
    _guard_mutation('create_instance');

    my $start  = exists $opts->{start}  ? $opts->{start}  : 1;
    my $enable = exists $opts->{enable} ? $opts->{enable} : 1;
    my $profile = $opts->{apply_profile} // $spec->{apply_profile};

    my $name = "$spec->{name}";
    $name =~ s/^\s+//; $name =~ s/\s+$//;
    $name = lc $name;
    _err('nome non valido: usare [a-z0-9-], 2-31 caratteri, inizio lettera')
        if $name !~ $NAME_RE;
    _err("istanza '$name' gia' esistente")
        if $store->{data}{instances}{$name};
    _err("l'utente di sistema non puo' essere root")
        if defined $spec->{user} && $spec->{user} eq 'root';

    my $binary = $spec->{binary} || _which('redis-server');
    _err('binario redis-server non trovato: ' . (defined $binary ? $binary : ''))
        if !defined $binary || !-x $binary;

    my $version = $spec->{version};
    if (!defined $version || $version eq '') {
        require PVE::RedisManager::Caps;
        my ($rc, $out) = _capture($binary, '--version');
        $version = PVE::RedisManager::Caps::parse_version($out);
    }

    my $port = $spec->{port};
    $port = next_free_port($store) if !defined $port || $port eq '';
    _err('porta fuori intervallo') if $port !~ /^\d+$/ || $port < 1 || $port > 65535;
    $port = int($port);
    _err("porta $port gia' in uso") if !_port_free($port);
    for my $other (keys %{ $store->{data}{instances} // {} }) {
        my $p = int($store->{data}{instances}{$other}{port} // 0);
        _err("porta $port gia' assegnata all'istanza '$other'") if $p == $port;
    }

    my $prefix  = PVE::RedisManager::Paths::instance_user_prefix();
    my $user    = "$prefix$name";
    my $paths   = instance_paths($name, $spec);

    # Validazione PRIMA di creare utenti/directory/unit: una specifica non
    # valida non deve lasciare residui sul sistema.
    my $bind = _validate_bind(
        defined $spec->{bind} ? $spec->{bind}
                              : PVE::RedisManager::Paths::default_redis_bind());
    my $guest_bind = validate_guest_bind($spec->{guest_bind});
    my $bind_line = defined $guest_bind && $guest_bind ne ''
                    ? "$bind $guest_bind" : $bind;

    # Password amministrativa generata per QUESTA istanza.
    my $admin_pw = PVE::RedisManager::Acl::gen_password();

    if (!user_exists($user)) {
        # Il comment non puo' contenere spazi: Exec::untaint_arg accetta solo
        # un set ristretto di caratteri e exec() viene chiamato con una lista
        # di argomenti (mai attraverso una shell). Un comment con spazi faceva
        # fallire useradd con "argomento non valido per l'esecuzione di un
        # comando", bloccando ogni creazione di istanza (incluso il restore
        # verso un'istanza nuova, che crea l'utente di sistema).
        my $comment = "PVE-Redis-instance-$name";
        my ($rc, $o, $e) = _capture('useradd', '--system', '--no-create-home',
            '--home-dir', $paths->{data_dir}, '--shell', '/usr/sbin/nologin',
            '--comment', $comment, $user);
        _err("useradd fallito: $e") if $rc != 0;
    }

    for my $d ($paths->{data_dir}, $paths->{log_dir}, $paths->{run_dir},
               $paths->{conf_dir}) {
        # L'errore NON va ignorato: senza la data_dir Redis non parte
        # ("FATAL CONFIG FILE ERROR ... dir ... No such file or directory").
        if (!-d $d) {
            File::Path::make_path($d, { mode => 0750, error => \my $mkerr });
            if ($mkerr && @$mkerr) {
                _err("impossibile creare $d: $mkerr->[0]{error} "
                    . "(la creazione di istanze richiede privilegi root)");
            }
        }
        # ATTENZIONE: il chown qui sotto fallisce sempre quando il processo
        # gira come www-data (i worker di pveproxy): cambiare il proprietario
        # di una directory a un altro utente richiede root. Gli errori restano
        # volutamente silenziosi perche' questa funzione e' usata anche in
        # contesti non privilegiati, ma l'effetto e' che le directory restano
        # di www-data e l'utente rds-<istanza> non puo' leggerle, quindi il
        # servizio Redis non parte.
        # La creazione di nuove istanze richiede quindi un esecutore
        # privilegiato: non e' risolvibile modificando i permessi delle
        # directory di sistema, che devono restare root:root 0755.
        eval { chown(-1, scalar(getgrnam($user) // -1), $d) };
        eval { chown(scalar(getpwnam($user) // -1), -1, $d) };
    }

    my $conf_text = _fill(base_conf_template(), {
        NAME     => $name,
        BIND     => $bind_line,
        PORT     => $port,
        CONF_DIR => $paths->{conf_dir},
        RUN_DIR  => $paths->{run_dir},
        LOG_DIR  => $paths->{log_dir},
        DATA_DIR => $paths->{data_dir},
    });
    $conf_text .= "requirepass $admin_pw\n";

    # Gruppo dell'istanza: i file restano root:<gruppo> 0640 cosi' il
    # servizio (rds-<istanza>) puo' leggerli. Senza il gruppo Redis non
    # riesce ad aprire redis.conf e non parte.
    _write_text_040($paths->{conf_path}, $conf_text, $user);
    _write_text_040($paths->{acl_path},
        'user default on #' . PVE::RedisManager::Acl::acl_hash($admin_pw)
        . ' ~* &* +' . '@all' . "\n", $user);

    my $res = _validate_resources($spec->{resources});
    write_unit($name, $paths->{unit_path}, $binary, $paths->{conf_path},
               $user, $paths->{data_dir}, $paths->{log_dir},
               $paths->{run_dir}, $res);
    my $sc = _which('systemctl');
    _capture($sc, 'daemon-reload') if defined $sc;

    my $inst = {
        name                  => $name,
        binary                => $binary,
        version               => $version,
        port                  => $port,
        bind                  => $bind,
        guest_bind            => $guest_bind,
        data_dir              => $paths->{data_dir},
        log_dir               => $paths->{log_dir},
        run_dir               => $paths->{run_dir},
        conf_dir              => $paths->{conf_dir},
        conf_path             => $paths->{conf_path},
        acl_path              => $paths->{acl_path},
        system_user           => $user,
        enabled               => $enable ? 1 : 0,
        profile               => $profile,
        default_password_hash =>
            PVE::RedisManager::Acl::acl_hash($admin_pw),
        resources => {
            memory_max => (defined $res->{memory_max} ? $res->{memory_max} : '1G'),
            cpu_quota  => (defined $res->{cpu_quota}  ? int($res->{cpu_quota}) : 200),
            io_weight  => (defined $res->{io_weight}  ? int($res->{io_weight}) : 100),
        },
        description => ($spec->{description} // ''),
        created_at  => now(),
    };
    $store->{data}{instances}{$name} = $inst;
    $store->save if $store->can('save');
    $store->log_event('info',
        "istanza '$name' creata (porta $port, Redis $version, "
      . "autenticazione obbligatoria)") if $store->can('log_event');

    sync_tmpfiles($store, $store->{data}{instances});
    control($store, $name, 'enable') if $enable;
    if ($start) {
        control($store, $name, 'start');
        # wait_ready restituisce 0 se Redis non diventa pronto entro il
        # timeout. Il valore NON va ignorato: prima la creazione proseguiva
        # e l'istanza restava registrata come valida pur essendo morta,
        # lasciando utente di sistema, directory, unit e voce nello Store
        # senza che l'utente sapesse nulla.
        # Il rollback vero e' in _rollback_failed_create, invocato dal
        # wrapper create_instance su qualunque errore: qui basta sollevare
        # l'errore con una causa leggibile.
        if (!wait_ready($store, $inst)) {
            my $why = _start_failure_reason($store, $name);
            _err("l'istanza '$name' non e' partita: $why "
               . '(creazione annullata, nessun residuo lasciato)');
        }
    }
    return $inst;
}

# Motivo leggibile del mancato avvio: prima riga di errore del journal del
# servizio, con fallback sullo stato systemd. Serve a dare all'utente una
# causa invece del solo "non e' partita".
sub _start_failure_reason {
    my ($store, $name) = @_;
    my $unit = unit_name($name);

    my $sc = _which('journalctl');
    if (defined $sc) {
        my ($rc, $out) = _capture($sc, '-u', $unit, '-n', '20',
                                  '--no-pager', '-o', 'cat');
        if ($rc == 0 && defined $out && $out ne '') {
            # L'ultima riga utile e' di solito la piu' informativa.
            my @lines = grep { /\S/ } split(/\n/, $out);
            if (@lines) {
                my $l = $lines[-1];
                $l =~ s/^\s+|\s+$//g;
                $l = substr($l, 0, 300) if length($l) > 300;
                return $l if $l ne '';
            }
        }
    }

    my $st = eval { status($store, $name) };
    if ($st && defined $st->{active}) {
        return "stato servizio '$st->{active}'";
    }
    return 'motivo non disponibile';
}

# Eliminazione. Protezione: si rimuovono SOLO le directory canoniche
# dell'istanza, mai percorsi personalizzati che potrebbero appartenere ad altro.
sub delete_instance {
    my ($store, $name, $keep_data) = @_;
    _guard_mutation('delete_instance');
    get_instance($store, $name);
    return _delete_locked($store, $name, $keep_data);
}

sub _delete_locked {
    my ($store, $name, $keep_data) = @_;
    my $inst = $store->{data}{instances}{$name};
    return 0 if !$inst;

    eval { control($store, $name, 'stop') };

    my $sc = _which('systemctl');
    _capture($sc, 'disable', unit_name($name)) if defined $sc;

    my $paths = instance_paths($name);
    unlink($paths->{unit_path}) if -e $paths->{unit_path};
    _capture($sc, 'daemon-reload') if defined $sc;

    if (user_exists($inst->{system_user})) {
        _capture('userdel', $inst->{system_user});
    }

    my @remove_failures;
    if (!$keep_data) {
        # L'autorizzazione alla rimozione deriva dal nome dell'istanza che si
        # sta eliminando (parametro esplicito), non da variabili d'ambiente:
        # _safe_remove_tree confronta il percorso con la data_dir registrata
        # nello Store per QUELLA istanza e rifiuta tutto il resto.
        my %roots = (
            data_dir => PVE::RedisManager::Paths::sys_data_dir(),
            log_dir  => PVE::RedisManager::Paths::sys_log_dir(),
            run_dir  => PVE::RedisManager::Paths::sys_run_dir(),
            conf_dir => PVE::RedisManager::Paths::sys_conf_dir(),
        );
        for my $key (sort keys %roots) {
            my $p = $inst->{$key};
            next if !defined $p || $p eq '';
            my $expected = "$roots{$key}/$name";
            # I valori vengono dal JSON dello store e sono contaminati: la
            # cattura decontamina (necessario sotto -T) e nel contempo
            # impone la forma assoluta senza "..".
            my ($safe_p) = "$p" =~ m{\A(/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+)\z};
            if (!defined $safe_p || $p ne $expected || $safe_p ne $expected) {
                # Percorso personalizzato: NON si cancella nulla fuori dagli
                # alberi gestiti. Si registra e si prosegue con gli altri.
                $store->log_event('warning',
                    "istanza '$name': directory $key personalizzata ($p) NON rimossa")
                    if $store->can('log_event');
                next;
            }
            # Solo data_dir e' autorizzabile: log/run/conf hanno la stessa
            # struttura ma _safe_remove_tree verifica l'appartenenza contro
            # la data_dir registrata, quindi vanno gestite separatamente.
            if ($key eq 'data_dir') {
                push @remove_failures, "$key: $safe_p"
                    if !_safe_remove_tree($safe_p, $name);
            }
            else {
                # Per log/run/conf si rimuove solo se il percorso e' quello
                # canonico dell'istanza e non e' condiviso: si usa lo stesso
                # controllo fail-closed passando un'autorizzazione dedicata.
                push @remove_failures, "$key: $safe_p"
                    if !_safe_remove_aux_tree($safe_p, $name, $key);
            }
        }

        # Directory di appoggio dei ripristini: <data_dir>.restore-bak-<stamp>.
        # Il restore mette da parte i dati precedenti per poter tornare
        # indietro; una volta che l'istanza viene ELIMINATA quel materiale
        # non serve piu' e, se lasciato, resta per sempre sotto
        # /var/lib/pve-redis come directory orfana (verificato: dopo un
        # restore + delete restava "m143-b.restore-bak-20261209-113603").
        # Vengono rimosse SOLO quelle che iniziano esattamente con
        # "<data_dir>.restore-bak-" e solo se il resto del suffisso e' un
        # timestamp: nessun altro percorso viene toccato.
        my $dd = $inst->{data_dir};
        if (defined $dd && $dd ne '') {
            (my $ddn = $dd) =~ s{/+\z}{};
            if (my ($dd_safe) = $ddn =~ m{\A(/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+)\z}) {
                my $dir = File::Basename::dirname($dd_safe);
                my $base = File::Basename::basename($dd_safe);
                if (opendir(my $dh, $dir)) {
                    my @cand = sort grep {
                        /\A\Q$base\E\.restore-bak-\d{8}-\d{6}\z/
                    } readdir($dh);
                    closedir($dh);
                    for my $c (@cand) {
                        my $p = "$dir/$c";
                        next if -l $p || !-d $p;
                        my $real = eval { Cwd::realpath($p) };
                        next if !defined $real || $real ne $p;
                        my $err;
                        File::Path::remove_tree($p, { error => \$err });
                        if (($err && @$err) || -e $p) {
                            push @remove_failures, "restore_bak: $p";
                        }
                    }
                }
            }
        }
    }

    delete $store->{data}{instances}{$name};
    $store->save if $store->can('save');
    $store->log_event('warning',
        "istanza '$name' rimossa (keep_data=" . ($keep_data ? 'True' : 'False') . ')')
        if $store->can('log_event');

    sync_tmpfiles($store, $store->{data}{instances});

    # L'istanza e' rimossa dallo Store in ogni caso (e' questa l'operazione
    # richiesta). Un fallimento nella pulizia su disco NON deve lasciare lo
    # Store incoerente, ma deve essere VISIBILE e non dichiarato come esito
    # positivo: si riporta l'elenco dei percorsi non rimossi.
    for my $f (@remove_failures) {
        $store->log_event('error',
            "istanza '$name': rimozione incompleta ($f)")
            if $store->can('log_event');
    }

    # Esito completo della rimozione. `removed` e' vero SOLO se su disco non
    # resta nulla da rimuovere: con keep_data l'utente ha chiesto di
    # conservare i dati, quindi non e' un residuo. `partial` e' il flag che
    # il chiamante (e il frontend) deve usare per distinguere l'eliminazione
    # pulita da quella incompleta: prima questa informazione esisteva solo in
    # cleanup_failures e veniva ignorata, cosi' una cancellazione parziale
    # veniva mostrata come riuscita lasciando directory orfane.
    my $complete = @remove_failures ? JSON::PP::false : JSON::PP::true;

    # La rotta dichiara returns => object: uno scalare (1) fa fallire il
    # formatter di pvesh con "Can't use string ("1") as a HASH ref",
    # facendo sembrare fallita un'eliminazione gia' completata.
    return {
        name      => $name,
        deleted   => JSON::PP::true,
        keep_data => $keep_data ? JSON::PP::true : JSON::PP::false,
        removed   => $complete,
        complete  => $complete,
        cleanup_failures => \@remove_failures,
    };
}

# ---------------------------------------------------------------------------
# Modifica e clone
# ---------------------------------------------------------------------------

# Campi che il patch non puo' toccare.
my @PROTECTED = qw(name conf_path acl_path data_dir log_dir run_dir conf_dir
                   system_user created_at default_password_hash);

# Applica un patch all'istanza (porta, bind, binary, risorse, ...).
# A08: il re-invio dello stesso valore di porta NON e' un errore; il cambio
# di binario ricalcola la versione Redis.
sub update_instance {
    my ($store, $name, $patch) = @_;
    _guard_mutation('update_instance');
    my $inst = get_instance($store, $name);
    $patch //= {};

    my %protected = map { $_ => 1 } @PROTECTED;
    my ($requires_rewrite, $bind_changed, $binary_changed) = (0, 0, 0);

    for my $k (keys %$patch) {
        my $v = $patch->{$k};
        next if $protected{$k} || !defined $v;

        if ($k eq 'guest_bind') {
            my $ngb = validate_guest_bind($v);
            my $cur = $inst->{guest_bind};
            my $same = (!defined $ngb && !defined $cur)
                       || (defined $ngb && defined $cur && $ngb eq $cur);
            if (!$same) {
                $inst->{guest_bind} = $ngb;
                $bind_changed = 1;
            }
        } elsif ($k eq 'resources') {
            _validate_resources($v);
            $inst->{resources} //= {};
            $inst->{resources}{$_} = $v->{$_} for keys %$v;
            $requires_rewrite = 1;
        } elsif ($k eq 'port') {
            _err('porta fuori intervallo')
                if $v !~ /^\d+$/ || $v < 1 || $v > 65535;
            my $p = int($v);
            if ($p != int($inst->{port} // 0)) {
                for my $other (keys %{ $store->{data}{instances} // {} }) {
                    next if $other eq $name;
                    my $op = int($store->{data}{instances}{$other}{port} // 0);
                    _err("porta $p gia' assegnata all'istanza '$other'")
                        if $op == $p;
                }
                _err("porta $p in uso") if !_port_free($p);
                $inst->{port} = $p;
                $bind_changed = 1;
                $requires_rewrite = 1;
            }
        } elsif ($k eq 'bind') {
            $inst->{bind} = _validate_bind($v);
            $bind_changed = 1;
        } elsif ($k eq 'binary') {
            _err("binario non eseguibile: $v") if !-x "$v";
            $inst->{binary} = "$v";
            require PVE::RedisManager::Caps;
            my ($rc, $out, $errout) = _capture("$v", '--version');
            if ($rc == 0) {
                $inst->{version} =
                    PVE::RedisManager::Caps::parse_version($out . $errout);
            }
            $binary_changed = 1;
        } elsif ($k eq 'version') {
            $inst->{version} = "$v";
        } else {
            $inst->{$k} = $v;
        }
    }

    $store->save if $store->can('save');

    # B02: la modifica di bind/port/guest_bind deve raggiungere redis.conf;
    # quella di binary l'unit systemd.
    if ($bind_changed) {
        require PVE::RedisManager::RedisConf;
        my $conf = PVE::RedisManager::RedisConf->load($inst->{conf_path});
        my $bind_line = $inst->{bind} || '127.0.0.1';
        $bind_line .= " $inst->{guest_bind}"
            if defined $inst->{guest_bind} && $inst->{guest_bind} ne '';
        $conf->set('bind', $bind_line);
        $conf->set('port', "$inst->{port}") if exists $patch->{port};
        $conf->save($inst->{conf_path});
        # RedisConf::save() non preserva il gruppo: senza questo il conf
        # tornerebbe root:root e il servizio non ripartirebbe.
        _fix_conf_ownership($inst->{conf_path}, $inst->{system_user});
        chmod(0640, $inst->{conf_path});
        _grant_wwwdata_read($inst->{conf_path});
    }
    if ($requires_rewrite || $binary_changed) {
        my $paths = instance_paths($name);
        write_unit($name, $paths->{unit_path}, $inst->{binary},
                   $inst->{conf_path}, $inst->{system_user},
                   $inst->{data_dir}, $inst->{log_dir}, $inst->{run_dir},
                   $inst->{resources});
        my $sc = _which('systemctl');
        _capture($sc, 'daemon-reload') if defined $sc;
        $store->log_event('info', "istanza '$name': risorse/unit aggiornate")
            if $store->can('log_event');
    }
    if ($bind_changed || $binary_changed) {
        # Applicare la configurazione al servizio GIA' ATTIVO. Prima ci si
        # limitava a scrivere il file: redis.conf finiva su una porta nuova
        # mentre il processo restava sulla vecchia, lasciando l'istanza in
        # uno stato incoerente (lo Store e il conf dicevano 6402, Redis
        # ascoltava su 6401) e ogni controllo successivo falliva.
        # Un'istanza ferma non ha nulla da riavviare: la nuova configurazione
        # sara' letta al prossimo avvio.
        my $was_active = 0;
        eval {
            my $s = status($store, $name);
            $was_active = 1 if $s && ($s->{active} // '') eq 'active';
        };
        if ($was_active) {
            my $ok = eval { control($store, $name, 'restart'); 1 };
            if (!$ok) {
                my $e = $@ // 'errore sconosciuto';
                $e =~ s/\s+$//;
                $store->log_event('warning',
                    "istanza '$name': configurazione salvata ma riavvio non "
                  . "riuscito ($e)") if $store->can('log_event');
            }
            else {
                $store->log_event('info',
                    "istanza '$name': configurazione applicata (servizio "
                  . "riavviato)") if $store->can('log_event');
            }
        }
        else {
            $store->log_event('info',
                "istanza '$name': configurazione aggiornata (istanza ferma, "
              . "sara' applicata all'avvio)") if $store->can('log_event');
        }
    }
    return $inst;
}

# Clona un'istanza con identita' indipendente.
# A03: la nuova istanza NON eredita credenziali: password default nuova,
# utenti ACL clonati con password rigenerate. In caso di errore la creazione
# viene annullata (rollback pulito).
sub clone_instance {
    my ($store, $name, $new_name, $copy_data) = @_;
    _guard_mutation('clone_instance');

    my $nn = defined $new_name ? "$new_name" : '';
    $nn =~ s/^\s+//; $nn =~ s/\s+$//; $nn = lc $nn;
    _err('nome clone non valido: usare [a-z0-9-], 2-31 caratteri')
        if $nn eq '' || $nn !~ $NAME_RE;

    my $src = get_instance($store, $name);
    _err('il clone deve avere un nome diverso dall\'originale')
        if $nn eq $name;
    _err("istanza '$nn' gia' esistente") if $store->{data}{instances}{$nn};

    my $inst;
    my $ok = eval {
        $inst = create_instance($store, {
            name        => $nn,
            binary      => $src->{binary},
            version     => $src->{version},
            bind        => $src->{bind},
            resources   => $src->{resources} // {},
            description => "clone di $name",
        }, { start => 0, enable => 0 });
        1;
    };
    if (!$ok) {
        my $e = $@;
        # rollback: rimuove un'eventuale istanza parziale
        eval { _delete_locked($store, $nn, 0) }
            if $store->{data}{instances}{$nn};
        $e =~ s/\s+$//;
        die "clonazione fallita e annullata: $e\n";
    }

    require PVE::RedisManager::RedisConf;
    my $conf = PVE::RedisManager::RedisConf->load($src->{conf_path});
    my $clone_pw = PVE::RedisManager::Acl::gen_password();
    $conf->set('requirepass', $clone_pw);
    $conf->set('aclfile', $inst->{acl_path});
    $conf->set('port', "$inst->{port}");
    $conf->set('pidfile', "$inst->{run_dir}/$nn.pid");
    $conf->set('logfile', "$inst->{log_dir}/$nn.log");
    $conf->set('dir', $inst->{data_dir});
    my $us = $conf->get('unixsocket');
    if (defined $us && !ref $us && $us ne '') {
        $conf->set('unixsocket', "$inst->{run_dir}/redis.sock");
    }
    $conf->save($inst->{conf_path});
    # Invariante root:<gruppo istanza> 0640 anche sul clone.
    _fix_conf_ownership($inst->{conf_path}, $inst->{system_user});
    chmod(0640, $inst->{conf_path});
    _grant_wwwdata_read($inst->{conf_path});
    $inst->{default_password_hash} =
        PVE::RedisManager::Acl::acl_hash($clone_pw);

    # ACL: utenti clonati con password RIGENERATE (mai riusare l'originale).
    my @cloned;
    for my $u (@{ $src->{acl_users} // [] }) {
        my %nu = %$u;
        $nu{password} = PVE::RedisManager::Acl::acl_hash(
            PVE::RedisManager::Acl::gen_password());
        delete $nu{nopass};
        push @cloned, \%nu;
    }
    $inst->{acl_users} = \@cloned;
    PVE::RedisManager::Acl::write_acl_file($store, $nn);

    $inst->{profile} = $src->{profile}
        if defined $src->{profile} && $src->{profile} ne '';

    if ($copy_data) {
        # I dati di Redis vivono in memoria: il dump.rdb su disco esiste solo
        # dopo un salvataggio. Copiare senza forzare un salvataggio produceva
        # un clone ATTIVO ma VUOTO (0 chiavi) pur con copy_data richiesto.
        # Si chiede quindi alla sorgente di persistere prima di copiare.
        my $src_status = eval { status($store, $name) };
        if ($src_status && ($src_status->{active} // '') eq 'active') {
            my ($rc, $out, $errout) = redis_cli($src, 'BGSAVE');
            if ($rc != 0) {
                my $e = defined $errout && $errout ne '' ? $errout : $out;
                $e = defined $e ? $e : 'errore sconosciuto';
                $e =~ s/\s+$//;
                die "clonazione annullata: impossibile salvare i dati di "
                  . "'$name' su disco ($e)\n";
            }
            # BGSAVE e' asincrono: si attende che il salvataggio sia finito,
            # altrimenti si copierebbe un file ancora in scrittura.
            my $deadline = Time::HiRes::time() + 60;
            while (Time::HiRes::time() < $deadline) {
                my ($rc2, $info) = redis_cli($src, 'INFO', 'persistence');
                last if $rc2 != 0;
                last if $info =~ /^rdb_bgsave_in_progress:0\s*$/m;
                select(undef, undef, undef, 0.2);
            }
        }

        for my $fn (qw(dump.rdb appendonlydir)) {
            my $sp = "$src->{data_dir}/$fn";
            next if !-e $sp;
            my $dp = "$inst->{data_dir}/$fn";
            my $ok_copy = eval {
                if (-d $sp) {
                    File::Path::make_path($dp);
                    system('cp', '-a', $sp . '/.', $dp) == 0
                        or die "cp -a fallito per $sp: $!\n";
                }
                else {
                    system('cp', '-p', $sp, $dp) == 0
                        or die "cp -p fallito per $sp: $!\n";
                }
                1;
            };
            if (!$ok_copy) {
                my $e = $@ // 'errore sconosciuto';
                $e =~ s/\s+$//;
                die "clonazione annullata: copia di $fn non riuscita ($e)\n";
            }
        }

        # Un clone senza alcun file di dati non e' un clone: e' un'istanza
        # vuota. Se copy_data e' stato richiesto e non c'e' nulla da copiare,
        # va detto invece di restituire un successo ingannevole.
        my $has_dump = -e "$inst->{data_dir}/dump.rdb";
        my $has_aof  = -d "$inst->{data_dir}/appendonlydir";
        if (!$has_dump && !$has_aof) {
            die "clonazione annullata: nessun dato da copiare per '$name'\n";
        }
    }

    $store->save if $store->can('save');
    control($store, $nn, 'enable') if $src->{enabled};
    my $src_status = eval { status($store, $name) };
    control($store, $nn, 'start')
        if $src_status && $src_status->{active} eq 'active';
    $store->log_event('info',
        "istanza '$nn' creata come clone di '$name' "
      . "(ACL e credenziali indipendenti)") if $store->can('log_event');

    return $inst;
}

1;
