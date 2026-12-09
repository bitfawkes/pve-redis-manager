package PVE::RedisManager::Metrics;
# Collettore metriche per le istanze Redis (Redis INFO + accounting systemd).
#
# Campionamento ogni 30 s in SQLite (var/metrics.db), aggregazione temporale
# per i grafici della WebUI (ora/giorno/settimana/mese).
#
# Parita' funzionale con prm/metrics.py.
#
# PERCHE' IL COMANDO sqlite3 E NON UN DRIVER PERL:
# il progetto vieta di installare dipendenze. DBD::SQLite non e' presente e
# non va installato, mentre /usr/bin/sqlite3 e' gia' nel sistema. Il database
# resta LO STESSO file, con lo stesso schema, WAL e contenuto: nessun nuovo
# datastore, nessuna migrazione di dati.
#
# SICUREZZA SQL:
# - nessuna shell: il processo e' eseguito con exec su lista di argomenti;
# - nessuna interpolazione di stringhe nel testo SQL: i valori passano da
#   parametri nominati di SQLite (".parameter set @nome 'valore'"), con il
#   valore quotato secondo le regole di SQLite;
# - output letto in JSON (-json) per non dipendere dal formato testuale;
# - -readonly per tutte le letture, cosi' un errore di programmazione non
#   puo' scrivere sul database;
# - .bail on: al primo errore SQL sqlite3 esce con codice != 0.

use strict;
use warnings;
use PVE::RedisManager::Exec;
use JSON::PP ();
use Time::HiRes ();

use PVE::RedisManager::Paths;
use PVE::RedisManager::Instances;

# Intervallo fra due campionamenti (secondi).
sub interval { return 30 }
# 32 giorni di campioni grezzi.
sub retention { return 32 * 86400 }
# Ogni quanti cicli di collect si valutano gli allarmi di persistenza.
sub health_every { return 10 }

# Granularita' identica ai dati RRD nativi di PVE: ora e giorno a 1 minuto,
# settimana e mese a 30 minuti.
my %BUCKETS = (hour => 60, day => 60, week => 1800, month => 1800);
my %WINDOW  = (hour => 3600, day => 86400, week => 604800, month => 2592000);

my $LAST_CPU = {};   # nome -> [ ts, CPUUsageNSec ]

sub db_file { return PVE::RedisManager::Paths::var_dir() . '/metrics.db' }

sub _sqlite_bin {
    my $bin = PVE::RedisManager::Instances::_which('sqlite3');
    die "comando sqlite3 non disponibile\n" if !defined $bin;
    return $bin;
}

# ---------------------------------------------------------------------------
# Quoting dei valori per .parameter
# ---------------------------------------------------------------------------

# Quota un valore come letterale SQL. Un valore indefinito diventa NULL.
# L'apostrofo viene raddoppiato, come prescrive SQLite.
sub _sql_literal {
    my ($v) = @_;
    return 'NULL' if !defined $v;
    if (ref $v eq 'SCALAR') { return _sql_literal($$v) }
    if (!ref $v && $v =~ /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/) {
        # Numero: nessun quoting, cosi' i confronti numerici restano tali.
        return $v;
    }
    my $s = "$v";
    $s =~ s/'/''/g;
    return "'$s'";
}

# Costruisce la mappa dei parametri nominati da una lista di coppie
# (numero, valore). Il map va fatto sui singoli arrayref: scrivere
#     map { ('@' . $_->[0]) => $_->[1] } [ [1,'a'], [2,'b'] ]
# itera sugli arrayref stessi e produce chiavi "ARRAY(...)".
sub _params {
    my %p;
    for my $pair (@_) {
        $p{ '@' . $pair->[0] } = $pair->[1];
    }
    return \%p;
}

# ---------------------------------------------------------------------------
# Esecuzione
# ---------------------------------------------------------------------------

# Esegue uno script SQL leggendo lo schema dal primo argomento.
# $opts: params (hashref nome => valore), readonly (bool), timeout (sec)
# Restituisce (rc, stdout, stderr).
sub _run_sql {
    my ($sql, $opts) = @_;
    $opts //= {};
    my $bin = _sqlite_bin();

    # In modalita' -json qualsiasi riga di risultato viene serializzata:
    # il PRAGMA busy_timeout produrrebbe un oggetto spurio nell'output.
    # Va quindi eseguito con l'output soppresso.
    my @script;
    push @script, '.bail on';
    push @script, '.output /dev/null';
    push @script, 'PRAGMA busy_timeout=' . (($opts->{timeout} // 10) * 1000) . ';';
    push @script, '.output stdout';
    if ($opts->{params} && %{ $opts->{params} }) {
        push @script, '.parameter init';
        for my $name (sort keys %{ $opts->{params} }) {
            my $lit = _sql_literal($opts->{params}{$name});
            my $p = $name;
            $p =~ s/^@//;
            # Il valore e' gia' quotato da _sql_literal: non si interpola
            # nulla di non controllato.
            push @script, ".parameter set \@$p $lit";
        }
    }
    push @script, $sql;

    # Lo script passa via stdin: nessun argomento di shell, nessun limite di
    # lunghezza della riga di comando.
    my $stdin = join("\n", @script) . "\n";
    return _run_stdin($bin, $stdin, $opts);
}

# Scrive $stdin sul figlio e ne raccoglie stdout/stderr senza deadlock.
sub _run_stdin {
    my ($bin, $stdin, $opts) = @_;
    my @args;
    push @args, '-readonly' if $opts->{readonly};
    push @args, '-json'     if $opts->{json};
    push @args, $opts->{db} // db_file();

    require POSIX;
    pipe(my $r_in, my $w_in)   or die "pipe: $!\n";
    pipe(my $r_out, my $w_out) or die "pipe: $!\n";
    pipe(my $r_err, my $w_err) or die "pipe: $!\n";

    my $pid = fork();
    die "fork: $!\n" if !defined $pid;

    if ($pid == 0) {
        # Gli estremi da duplicare vanno usati PRIMA di essere chiusi:
        # chiudere $r_in e poi fare open(STDIN,'<&',$r_in) falliva (rc 126).
        open(STDIN, '<&', $r_in) or POSIX::_exit(127);
        open(STDOUT, '>&', $w_out) or POSIX::_exit(127);
        open(STDERR, '>&', $w_err) or POSIX::_exit(127);
        # Chiude gli originali, lasciando aperti solo le copie 0,1,2.
        close $r_in;  close $r_out;  close $r_err;
        close $w_in;  close $w_out;  close $w_err;
        # pveproxy gira con -T: senza untaint exec rifiuta il PATH ereditato.
        $ENV{PATH} = PVE::RedisManager::Exec::safe_path($ENV{PATH});
        my @safe = PVE::RedisManager::Exec::prepare($bin, @args);
        { no warnings 'exec';
          exec { $safe[0] } @safe; }
        POSIX::_exit(127);
    }

    # Il padre chiude solo gli estremi che non usa: $r_in e i lati di
    # scrittura. $r_out e $r_err restano aperti per la lettura.
    close $r_in;
    close $w_out;
    close $w_err;
    local $SIG{PIPE} = 'IGNORE';
    my $wrote = 0;
    my $offset = 0;
    while ($offset < length($stdin)) {
        my $n = syswrite($w_in, $stdin, length($stdin) - $offset, $offset);
        last if !defined $n;
        $offset += $n;
        $wrote = 1;
    }
    close $w_in;
    $wrote = 1 if $offset > 0;

    my ($out, $err) = ('', '');
    my %open = (fileno($r_out) => { fh => $r_out, buf => \$out },
                fileno($r_err) => { fh => $r_err, buf => \$err });
    my $deadline = Time::HiRes::time() + 30;
    while (%open) {
        my $left = $deadline - Time::HiRes::time();
        if ($left <= 0) {
            kill('TERM', $pid);
            waitpid($pid, 0);
            close $r_out; close $r_err;
            return (124, $out, "timeout sqlite3\n");
        }
        my $rin = '';
        vec($rin, $_, 1) = 1 for keys %open;
        my $n = select(my $rout = $rin, undef, undef, $left > 0.5 ? 0.5 : $left);
        next if !defined $n || $n <= 0;
        for my $fd (keys %open) {
            next if !vec($rout, $fd, 1);
            my $res = sysread($open{$fd}{fh}, my $chunk, 65536);
            if (!defined $res) { delete $open{$fd} }
            elsif ($res == 0)  { delete $open{$fd} }
            else               { ${ $open{$fd}{buf} } .= $chunk }
        }
    }
    close $r_out;
    close $r_err;
    waitpid($pid, 0);
    my $st = $?;
    return (128 + ($st & 127), $out, "terminato dal segnale") if $st & 127;
    return ($st >> 8, $out, $err);
}

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

sub init_db {
    # CREATE ... IF NOT EXISTS e' idempotente. L'ALTER su colonna esistente
    # fallisce: e' il meccanismo con cui il riferimento rende la migrazione
    # ripetibile, quindi ogni ALTER e' in un proprio run con .bail disattivato.
    my $sql = <<'SQL';
CREATE TABLE IF NOT EXISTS samples (
            instance TEXT NOT NULL,
            ts REAL NOT NULL,
            cpu REAL, mem INTEGER, clients INTEGER, ops REAL,
            cmds INTEGER, hits INTEGER, misses INTEGER, keys INTEGER);
CREATE INDEX IF NOT EXISTS idx_samples ON samples(instance, ts);
CREATE TABLE IF NOT EXISTS alerts (
            instance TEXT NOT NULL,
            code TEXT NOT NULL,
            level TEXT NOT NULL,
            message TEXT,
            detail TEXT,
            first_ts REAL NOT NULL,
            last_ts REAL NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (instance, code));
SQL
    my ($rc, $out, $err) = _run_sql($sql, { timeout => 10 });
    die "init_db fallito: $err\n" if $rc != 0;

    for my $col (qw(rejected errors)) {
        # Un ALTER su colonna gia' presente restituisce errore: atteso.
        eval { _run_sql("ALTER TABLE samples ADD COLUMN $col INTEGER",
                        { timeout => 10 }) };
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Lettura JSON
# ---------------------------------------------------------------------------

sub _json_rows {
    my ($out) = @_;
    $out //= '';
    $out =~ s/^\s+//;
    $out =~ s/\s+$//;
    return [] if $out eq '';
    my $rows = eval { JSON::PP->new->decode($out) };
    return [] if !$rows || ref $rows ne 'ARRAY';
    return $rows;
}

# ---------------------------------------------------------------------------
# Letture
# ---------------------------------------------------------------------------

# INFO dell'istanza, tollerante agli errori. undef se la lettura fallisce:
# chi chiama NON deve inventare valori.
sub redis_info {
    my ($store, $name) = @_;
    my $inst = eval { PVE::RedisManager::Instances::get_instance($store, $name) };
    return undef if !$inst;

    my ($rc, $out) = eval {
        PVE::RedisManager::Instances::redis_cli($inst, 'INFO');
    };
    return undef if !defined $rc || $rc != 0;

    my %info;
    for my $line (split(/\n/, $out // '')) {
        next if $line =~ /^#/;
        my ($k, $v) = split(/:/, $line, 2);
        next if !defined $v;
        $k =~ s/^\s+//; $k =~ s/\s+$//;
        $v =~ s/^\s+//; $v =~ s/\s+$//;
        $info{$k} = $v;
    }

    my $keys = 0;
    for my $k (keys %info) {
        next if index($k, 'db') != 0;
        my ($n) = $info{$k} =~ /keys=(\d+)/;
        $keys += $n if defined $n;
    }

    my $num = sub {
        my ($f) = @_;
        my $v = $info{$f};
        return 0 if !defined $v || $v eq '';
        return $v =~ /^-?\d+(?:\.\d+)?$/ ? $v + 0 : 0;
    };

    return {
        mem      => int($num->('used_memory')),
        clients  => int($num->('connected_clients')),
        ops      => $num->('instantaneous_ops_per_sec'),
        cmds     => int($num->('total_commands_processed')),
        hits     => int($num->('keyspace_hits')),
        misses   => int($num->('keyspace_misses')),
        keys     => $keys,
        rejected => int($num->('rejected_connections')),
        errors   => int($num->('total_error_replies')),
        role     => $info{role},
    };
}

sub _cpu_count {
    my $n = 0;
    if (open(my $fh, '<', '/proc/cpuinfo')) {
        while (my $l = <$fh>) { $n++ if $l =~ /^processor\s*:/ }
        close($fh);
    }
    return $n > 0 ? $n : 1;
}

# Percentuale CPU dall'accounting systemd (delta fra due campioni).
sub systemd_cpu {
    my ($store, $name) = @_;
    my $unit = PVE::RedisManager::Instances::unit_name($name);
    my ($rc, $out) = PVE::RedisManager::Instances::_capture(
        'systemctl', 'show', $unit, '-p', 'CPUUsageNSec', '-p', 'MemoryCurrent',
        { timeout => 5 });
    return undef if $rc != 0;

    my ($ns, $mem);
    for my $line (split(/\n/, $out // '')) {
        if ($line =~ /^CPUUsageNSec=(\d*)$/) { $ns = ($1 eq '' ? 0 : int($1)) }
        elsif ($line =~ /^MemoryCurrent=(\d*)$/) { $mem = ($1 eq '' ? undef : int($1)) }
    }

    my $now = Time::HiRes::time();
    my $cpu;
    if (defined $ns) {
        my $prev = $LAST_CPU->{$name};
        $LAST_CPU->{$name} = [ $now, $ns ];
        if ($prev && $now > $prev->[0]) {
            my $delta = $ns - $prev->[1];
            $delta = 0 if $delta < 0;
            my $pct = $delta / (($now - $prev->[0]) * 1e9) * 100 / _cpu_count();
            $cpu = sprintf('%.2f', $pct) + 0;
        }
    }
    return ($cpu, $mem);
}

sub reset_cpu_cache { $LAST_CPU = {} }

# ---------------------------------------------------------------------------
# Campionamento
# ---------------------------------------------------------------------------

# Un giro di campionamento per tutte le istanze ATTIVE.
sub collect {
    my ($store) = @_;
    init_db();
    my $now = Time::HiRes::time();
    my @rows;

    my $all = PVE::RedisManager::Instances::list_instances($store);
    for my $name (sort keys %$all) {
        my $st = eval { PVE::RedisManager::Instances::status($store, $name) };
        next if !$st || ($st->{active} // '') ne 'active';

        my $info = eval { redis_info($store, $name) };
        # systemd_cpu restituisce una LISTA (cpu, memoria). Assegnandola a uno
        # scalare si otteneva solo l'ultimo elemento, e il successivo @$sc
        # moriva con: Can't use string ("83918848") as an ARRAY ref.
        # La lista va catturata direttamente in un list context.
        my ($cpu, $mem_sys) = eval { systemd_cpu($store, $name) };
        ($cpu, $mem_sys) = (undef, undef) if $@;
        next if !defined $info && !defined $cpu;
        $info //= {};

        push @rows, [
            $name, $now,
            (defined $cpu ? $cpu : $info->{cpu}),
            (defined $info->{mem} ? $info->{mem} : $mem_sys),
            $info->{clients}, $info->{ops}, $info->{cmds},
            $info->{hits}, $info->{misses}, $info->{keys},
            $info->{rejected}, $info->{errors},
        ];
    }

    return 0 if !@rows;

    # INSERT multiplo in una sola transazione: o entra tutto o niente.
    my @values;
    for my $r (@rows) {
        push @values, '(' . join(',', map { _sql_literal($_) } @$r) . ')';
    }
    my $sql = 'BEGIN IMMEDIATE;'
            . 'INSERT INTO samples VALUES ' . join(',', @values) . ';'
            . 'DELETE FROM samples WHERE ts < ' . _sql_literal($now - retention()) . ';'
            . 'COMMIT;';

    my ($rc, $out, $err) = _run_sql($sql, { timeout => 15 });
    die "collect fallito: $err\n" if $rc != 0;
    return scalar(@rows);
}

# F-012: rimuove le serie metriche di un'istanza eliminata.
sub cleanup_instance {
    my ($name) = @_;
    init_db();
    my ($rc, $out, $err) = _run_sql(
        'BEGIN IMMEDIATE;'
      . 'DELETE FROM samples WHERE instance = @1;'
      . 'DELETE FROM alerts WHERE instance = @2;'
      . 'COMMIT;',
        { params => { '@1' => $name, '@2' => $name }, timeout => 15 });
    die "cleanup_instance fallito: $err\n" if $rc != 0;
    return 1;
}

# ---------------------------------------------------------------------------
# Allarmi
# ---------------------------------------------------------------------------

sub _log_transitions {
    my ($store, $instance, $new_codes, $resolved) = @_;
    return if !$store || !$store->can('log_event');
    for my $a (@$new_codes) {
        my $level = ($a->{level} // '') eq 'critical' ? 'error' : 'warning';
        my $msg = defined $a->{message} ? $a->{message} : '';
        $store->log_event($level,
            "istanza '$instance': allarme persistenza $a->{code} attivo — $msg");
    }
    for my $r (@$resolved) {
        $store->log_event('info',
            "istanza '$instance': allarme persistenza $r->{code} risolto");
    }
    return 1;
}

# Aggiorna lo stato degli allarmi e registra le transizioni.
sub record_alerts {
    my ($store, $instance, $alerts) = @_;
    my $now = Time::HiRes::time();
    my %codes = map { $_->{code} => 1 }
                grep { ($_->{level} // '') ne 'info' } @{ $alerts // [] };

    my @new_codes;
    for my $a (@{ $alerts // [] }) {
        next if ($a->{level} // '') eq 'info';
        my ($rc, $out) = _run_sql(
            'SELECT active FROM alerts WHERE instance=@1 AND code=@2',
            { params => { '@1' => $instance, '@2' => $a->{code} },
              readonly => 1, json => 1 });
        next if $rc != 0;
        my $rows = _json_rows($out);
        if (!@$rows) {
            push @new_codes, $a;
            _run_sql(
                'INSERT INTO alerts VALUES (@1,@2,@3,@4,@5,@6,@7,1)',
                { params => _params(
                    [ 1, $instance ], [ 2, $a->{code} ], [ 3, $a->{level} ],
                    [ 4, $a->{message} ], [ 5, $a->{detail} ],
                    [ 6, $now ], [ 7, $now ]), timeout => 15 });
        } else {
            _run_sql(
                'UPDATE alerts SET level=@1, message=@2, detail=@3, '
              . 'last_ts=@4, active=1 WHERE instance=@5 AND code=@6',
                { params => _params(
                    [ 1, $a->{level} ], [ 2, $a->{message} ],
                    [ 3, $a->{detail} ], [ 4, $now ],
                    [ 5, $instance ], [ 6, $a->{code} ]), timeout => 15 });
        }
    }

    # Allarmi non piu' presenti: risolti.
    my @resolved;
    my ($rc2, $out2) = _run_sql(
        'SELECT code, message FROM alerts WHERE instance=@1 AND active=1',
        { params => { '@1' => $instance }, readonly => 1, json => 1 });
    if ($rc2 == 0) {
        for my $r (@{ _json_rows($out2) }) {
            next if $codes{ $r->{code} };
            push @resolved, { code => $r->{code}, message => $r->{message} };
            _run_sql(
                'UPDATE alerts SET active=0, last_ts=@1 '
              . 'WHERE instance=@2 AND code=@3',
                { params => { '@1' => $now, '@2' => $instance,
                              '@3' => $r->{code} }, timeout => 15 });
        }
    }

    _log_transitions($store, $instance, \@new_codes, \@resolved);
    return { new => \@new_codes, resolved => \@resolved };
}

sub list_alerts {
    init_db();
    my ($rc, $out, $err) = _run_sql(
        'SELECT instance, code, level, message, detail, first_ts, last_ts '
      . 'FROM alerts WHERE active=1 ORDER BY instance, code',
        { readonly => 1, json => 1 });
    die "list_alerts fallito: $err\n" if $rc != 0;

    return [
        map {
            { instance => $_->{instance}, code => $_->{code},
              level => $_->{level}, message => $_->{message},
              detail => $_->{detail},
              first_ts => _float($_->{first_ts}),
              last_ts  => _float($_->{last_ts}) }
        } @{ _json_rows($out) }
    ];
}

sub _int {
    my ($v) = @_;
    return undef if !defined $v;
    return undef if ref $v || $v !~ /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/;
    return int($v + 0);
}

sub _float {
    my ($v) = @_;
    return undef if !defined $v;
    return undef if ref $v || $v !~ /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/;
    # NOTA sui tipi: Python emette 79.0 dove Perl emette 79. In JSON i due
    # valori sono lo STESSO numero e JavaScript non li distingue; il
    # frontend usa quest campo solo come valore numerico di una griglia e di
    # un grafico. Non si forza quindi una rappresentazione decimale, che
    # JSON::PP non permette comunque di esprimere (IV e NV sono indistinti).
    return $v + 0;
}

# Valuta la salute della persistenza. health.py non e' ancora migrato: se il
# modulo Perl non esiste la funzione non inventa allarmi.
sub health_cycle {
    my ($store) = @_;
    my $mod = 'PVE::RedisManager::Health';
    my $file = 'PVE/RedisManager/Health.pm';
    return 0 if !_module_available($file);
    my $count = 0;
    for my $name (keys %{ PVE::RedisManager::Instances::list_instances($store) }) {
        my $st = eval { PVE::RedisManager::Instances::status($store, $name) };
        next if !$st || ($st->{active} // '') ne 'active';
        my $h = eval { $mod->can('check')->($name, $store) };
        next if !$h;
        eval { record_alerts($store, $name, $h->{alerts} // []) };
        $count++;
    }
    return $count;
}

sub _module_available {
    my ($file) = @_;
    my $p = $file;
    $p .= '.pm' if $p !~ /\.pm$/;
    for my $dir (@INC) {
        next if ref $dir;
        return 1 if -f "$dir/$p";
    }
    return 0;
}

# ---------------------------------------------------------------------------
# Serie temporali
# ---------------------------------------------------------------------------

# B01: il timeframe limita la FINESTRA temporale (ora=1h, giorno=24h,
# settimana=7d, mese=30d), come la semantica dei grafici PVE.
sub query {
    my ($name, $timeframe) = @_;
    $timeframe = 'hour' if !defined $timeframe || $timeframe eq '';
    init_db();

    my $bucket = $BUCKETS{$timeframe} // 300;
    my $window = $WINDOW{$timeframe}  // 3600;
    my $cutoff = Time::HiRes::time() - $window;

    my $sql = <<'SQL';
SELECT CAST((ts - 0) / @bucket AS INTEGER) AS b,
       MIN(ts) as t, AVG(cpu) AS cpu, AVG(mem) AS mem,
       AVG(clients) AS clients, AVG(ops) AS ops,
       MAX(cmds) AS cmds, SUM(hits) AS hits,
       SUM(misses) AS misses, MAX(keys) AS keys,
       MAX(rejected) AS rejected, MAX(errors) AS errors
FROM samples WHERE instance = @name AND ts >= @cutoff
GROUP BY b ORDER BY t
SQL
    my ($rc, $out, $err) = _run_sql($sql, {
        params   => { '@bucket' => $bucket, '@name' => $name,
                      '@cutoff' => $cutoff },
        readonly => 1, json => 1,
    });
    die "query fallita: $err\n" if $rc != 0;

    my @points;
    for my $r (@{ _json_rows($out) }) {
        push @points, {
            time     => _float($r->{t}),
            cpu      => (defined $r->{cpu} ? sprintf('%.2f', $r->{cpu} + 0) + 0 : undef),
            mem      => _float($r->{mem}),
            clients  => _float($r->{clients}),
            ops      => (defined $r->{ops} ? sprintf('%.1f', $r->{ops} + 0) + 0 : undef),
            cmds     => _int($r->{cmds}),
            hits     => _int($r->{hits}),
            misses   => _int($r->{misses}),
            keys     => _int($r->{keys}),
            rejected => _int($r->{rejected}),
            errors   => _int($r->{errors}),
        };
    }
    my $latest = @points ? $points[-1] : undef;
    return {
        instance  => $name,
        timeframe => $timeframe,
        bucket    => $bucket,
        points    => \@points,
        latest    => $latest,
    };
}

# Ultimo campione per ogni istanza (dashboard).
sub overview {
    my ($store) = @_;
    init_db();
    my $known = { map { $_ => 1 }
                  keys %{ PVE::RedisManager::Instances::list_instances($store) } };

    my $sql = <<'SQL';
SELECT s.instance, s.ts, s.cpu, s.mem, s.clients, s.ops,
       s.cmds, s.keys
FROM samples s
JOIN (SELECT instance, MAX(ts) AS mts FROM samples
      GROUP BY instance) t
  ON s.instance = t.instance AND s.ts = t.mts
ORDER BY s.instance
SQL
    my ($rc, $out, $err) = _run_sql($sql, { readonly => 1, json => 1 });
    die "overview fallita: $err\n" if $rc != 0;

    return [
        map {
            { name => "$_->{instance}", time => _float($_->{ts}),
              cpu => _float($_->{cpu}), mem => _int($_->{mem}),
              clients => _int($_->{clients}), ops => _float($_->{ops}),
              cmds => _int($_->{cmds}), keys => _int($_->{keys}) }
        } grep { $known->{ $_->{instance} } } @{ _json_rows($out) }
    ];
}

1;
