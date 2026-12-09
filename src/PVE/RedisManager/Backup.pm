package PVE::RedisManager::Backup;

# Backup e restore dedicati per le istanze Redis (P0 persistenza).
#
# Traduzione fedele di prm/backup.py. Un backup e' sempre consistente e
# verificabile:
#   - RDB: BGSAVE, attesa, copia di dump.rdb, verifica con redis-check-rdb;
#   - AOF (dove applicabile): BGREWRITEAOF, attesa, copia di appendonlydir,
#     verifica con redis-check-aof (mai --fix sul backup: F-005);
#   - configurazione e ACL copiati sempre;
#   - metadati: versione, istanza, timestamp, dimensione, SHA-256 di ogni
#     file, esito delle verifiche.
#
# Il restore e' controllato: verifica integrita', compatibilita' versioni,
# preview, conferma esplicita, ripristino con rollback su errore. Non puo'
# mai sovrascrivere un'altra istanza: target diverso = nuova istanza.

use strict;
use warnings;
use PVE::RedisManager::Exec;
use File::Path qw(make_path remove_tree);
use File::Basename qw(basename dirname);
use File::Copy qw(copy);
use File::Find ();
use POSIX qw(strftime);
use Digest::SHA qw(sha256_hex);
use JSON::PP;
use Time::HiRes qw(time sleep);
use Time::Local qw(timegm timelocal);

use PVE::RedisManager::Paths;
use PVE::RedisManager::Store;
use PVE::RedisManager::Lock;
use PVE::RedisManager::Instances;
use PVE::RedisManager::RedisConf;
use PVE::RedisManager::Acl;
use PVE::RedisManager::Secrets;

our $JSON = JSON::PP->new->canonical->utf8;

# Frequenze predefinite per i timer systemd
our %FREQUENCIES = (
    hourly => '*-*-* *:17:00',
    daily  => '*-*-* 03:10:00',
    weekly => 'Mon *-*-* 03:20:00',
);

# Direttive che costituiscono l'IDENTITA' di un'istanza: non vengono mai
# ereditate da un backup (il restore su nuova istanza mantiene l'identita'
# nuova, rigenerata).
our @IDENTITY_DIRECTIVES = qw(
    bind port dir pidfile logfile aclfile requirepass unixsocket
    supervised daemonize
);

sub _err { die(defined $_[0] ? "$_[0]\n" : "errore\n") }

# ---------------------------------------------------------------------------
# Utilita' di base
# ---------------------------------------------------------------------------

sub now { return strftime('%Y-%m-%dT%H:%M:%S', localtime()) }

sub seq {
    my $hex = join '', map { sprintf('%02x', int(rand(256))) } 1 .. 3;
    return strftime('%Y%m%d-%H%M%S', localtime()) . "-$hex";
}

sub _sha256 {
    my ($path) = @_;
    open(my $fh, '<:raw', $path) or return undef;
    my $sha = Digest::SHA->new(256);
    $sha->addfile($fh);
    close($fh);
    return $sha->hexdigest();
}

sub _slurp {
    my ($path) = @_;
    open(my $fh, '<:raw', $path) or return undef;
    local $/ = undef;
    my $d = <$fh>;
    close($fh);
    return defined $d ? $d : '';
}

sub _spew {
    my ($path, $data) = @_;
    open(my $fh, '>:raw', $path) or return 0;
    print {$fh} $data;
    close($fh) or return 0;
    return 1;
}

sub _read_json_file {
    my ($path) = @_;
    my $t = _slurp($path);
    return undef if !defined $t;
    my $d = eval { $JSON->decode($t) };
    return (ref $d eq 'HASH') ? $d : undef;
}

sub _write_json_file {
    my ($path, $data) = @_;
    my $txt = $JSON->pretty->canonical->encode($data);
    my $tmp = "$path.tmp";
    return 0 if !_spew($tmp, $txt);
    return rename($tmp, $path) ? 1 : 0;
}

sub _isdir { return (-d $_[0] ? 1 : 0) }
sub _isfile { return (-f $_[0] ? 1 : 0) }

sub _mtime { return (stat($_[0]))[9] // 0 }

sub _size { return (stat($_[0]))[7] // 0 }

sub _which {
    my ($bin) = @_;
    return undef if !defined $bin || $bin eq '';
    return $bin if $bin =~ m{/} && -x $bin;
    for my $d (split(/:/, ($ENV{PATH} // ''))) {
        my $p = "$d/$bin";
        return $p if -x $p;
    }
    return undef;
}

# Esecuzione di un comando esterno con timeout, senza mai bloccare su input.
sub _run {
    my ($cmd, $opts) = @_;
    $opts //= {};
    my $timeout = $opts->{timeout} // 60;
    my $input   = $opts->{input};

    my ($r_out, $w_out, $r_err, $w_err);
    pipe($r_out, $w_out) or return { rc => -1, out => '', err => "pipe: $!" };
    pipe($r_err, $w_err) or return { rc => -1, out => '', err => "pipe: $!" };

    my $pid = fork();
    if (!defined $pid) {
        close($r_out); close($w_out); close($r_err); close($w_err);
        return { rc => -1, out => '', err => "fork: $!" };
    }

    if ($pid == 0) {
        close($r_out);
        close($r_err);
        open(STDOUT, '>&', $w_out) or POSIX::_exit(127);
        open(STDERR, '>&', $w_err) or POSIX::_exit(127);
        close($w_out);
        close($w_err);
        if (defined $input) {
            # open(STDIN, '<', \$scalar) dopo fork() fallisce con
            # "Bad file descriptor": il figlio non eredita lo scalare in
            # memoria in modo utilizzabile. Serve un file reale. Senza
            # questo, OGNI comando che chiede input su stdin (per esempio
            # redis-check-aof --fix, che chiede "Continue? [y/N]") moriva
            # con rc=127 e output vuoto, quindi la riparazione AOF non
            # poteva mai funzionare.
            my $rc_tmp = eval {
                require File::Temp;
                my ($fh, $path) = File::Temp::tempfile(
                    'prm-stdin-XXXXXX', TMPDIR => 1, UNLINK => 1);
                binmode($fh);
                print {$fh} $input;
                close($fh);
                open(STDIN, '<', $path) or POSIX::_exit(127);
                1;
            };
            if (!$rc_tmp) {
                # Fallback: senza input il comando prosegue in sola lettura
                # invece di bloccare il manager.
                open(STDIN, '<', '/dev/null') or POSIX::_exit(127);
            }
        }
        else {
            open(STDIN, '<', '/dev/null') or POSIX::_exit(127);
        }
        # exec non ritorna mai: il warning "Statement unlikely to be
        # reached" e' falso e sporcherebbe lo STDERR (visibile nei log di
        # pveproxy e nei comandi che leggono l'output).
        {
            # pveproxy gira con -T: il PATH ereditato e' contaminato e
            # exec lo rifiuta ("Insecure $ENV{PATH}"). Va ripulito, come
            # gia' avviene in Instances.pm.
            $ENV{PATH} = PVE::RedisManager::Exec::safe_path($ENV{PATH});
            my @safe = PVE::RedisManager::Exec::prepare(@$cmd);
            no warnings 'exec';
            exec { $safe[0] } @safe;
        }
        POSIX::_exit(127);
    }

    close($w_out);
    close($w_err);

    my ($out, $err) = ('', '');
    my $deadline = time() + $timeout;
    my %open = (fileno($r_out) => $r_out, fileno($r_err) => $r_err);
    my %is_err = (fileno($r_out) => 0, fileno($r_err) => 1);

    while (scalar keys %open) {
        my $left = $deadline - time();
        if ($left <= 0) {
            kill('TERM', $pid);
            sleep(0.2);
            kill('KILL', $pid);
            last;
        }
        my $rin = '';
        vec($rin, $_, 1) = 1 for keys %open;
        my $n = select(my $rout = $rin, undef, undef, $left);
        last if !defined $n || $n <= 0;
        for my $fd (keys %open) {
            next if !vec($rout, $fd, 1);
            my $buf = '';
            my $got = sysread($open{$fd}, $buf, 65536);
            if (!defined $got || $got == 0) {
                close($open{$fd});
                delete $open{$fd};
                next;
            }
            if ($is_err{$fd}) { $err .= $buf } else { $out .= $buf }
        }
    }
    close($_) for values %open;
    waitpid($pid, 0);
    my $rc = $?;
    my $code = ($rc == -1) ? -1 : ($rc & 127) ? 128 + ($rc & 127) : ($rc >> 8);
    return { rc => $code, out => $out, err => $err };
}

# ---------------------------------------------------------------------------
# LAST_BACKUP — puntatore all'ultimo backup valido
#
# Il puntatore contiene SOLO un percorso relativo verificabile
#   backups/<istanza>/<id>
# e viene scartato se la directory non esiste (mai puntatori orfani).
# ---------------------------------------------------------------------------

sub _instance_backup_dir {
    my ($inst_name, $bid) = @_;
    return PVE::RedisManager::Paths::backup_dir() . "/$inst_name/$bid";
}

sub write_last_backup {
    my ($inst_name, $bid) = @_;
    my $bd = _instance_backup_dir($inst_name, $bid);
    _err("backup '$bid' di '$inst_name' non presente su disco: "
        . "LAST_BACKUP non aggiornato") if !-d $bd;

    my $var  = PVE::RedisManager::Paths::var_dir();
    my $rel  = "backups/$inst_name/$bid";
    my $file = PVE::RedisManager::Paths::last_backup_file();
    my $tmp  = "$file.tmp";

    open(my $fh, '>', $tmp) or _err("impossibile scrivere $tmp: $!");
    print {$fh} "$rel\n";
    $fh->flush() if $fh->can('flush');
    eval { $fh->sync() } if $fh->can('sync');
    close($fh) or _err("chiusura $tmp fallita: $!");
    rename($tmp, $file) or _err("rename $tmp -> $file: $!");
    chmod(0600, $file);
    return $rel;
}

sub read_last_backup {
    my $file = PVE::RedisManager::Paths::last_backup_file();
    my $rel = _slurp($file);
    return undef if !defined $rel;
    $rel =~ s/^\s+//;
    $rel =~ s/\s+$//;
    return undef if $rel eq '';

    # solo percorsi relativi dentro var/backups (mai rollback deploy o /abs)
    return undef if $rel =~ m{^\.\.} || $rel =~ m{^/};
    return undef if $rel !~ m{/};
    my @parts = split(m{/+}, $rel);
    return undef if scalar @parts < 2 || $parts[0] ne 'backups';
    my $norm = join('/', @parts);
    my $full = PVE::RedisManager::Paths::var_dir() . "/$norm";
    return undef if !-d $full;
    return {
        instance => $parts[1],
        id       => scalar @parts > 2 ? $parts[2] : undef,
        path     => $norm,
    };
}

sub clear_last_backup_if {
    my ($inst_name, $bid) = @_;
    my $cur = read_last_backup();
    return 0 if !$cur;
    return 0 if ($cur->{instance} // '') ne $inst_name;
    return 0 if ($cur->{id} // '') ne $bid;
    my $file = PVE::RedisManager::Paths::last_backup_file();
    unlink($file);
    return 1;
}

# ---------------------------------------------------------------------------
# Interazione con l'istanza
# ---------------------------------------------------------------------------

sub _instance_password {
    my ($inst) = @_;
    return '' if !$inst || !$inst->{name};
    my $pw = eval { PVE::RedisManager::Instances::instance_password($inst) };
    return defined $pw ? $pw : '';
}

sub _cli {
    my ($inst, @args) = @_;
    my $timeout = 15;
    # l'ultimo argomento puo' essere { timeout => N }
    if (@args && ref $args[-1] eq 'HASH') {
        my $o = pop @args;
        $timeout = $o->{timeout} if defined $o->{timeout};
    }
    my @cmd = ('redis-cli', '-p', ($inst->{port} // ''), @args);
    local $ENV{REDISCLI_AUTH} = _instance_password($inst)
        if _instance_password($inst) ne '';
    return _run(\@cmd, { timeout => $timeout });
}

sub _info_field {
    my ($inst, $section, $field) = @_;
    my $timeout = (@_ > 3 && defined $_[3]) ? $_[3] : 15;
    my $r = _cli($inst, 'INFO', $section, { timeout => $timeout });
    return undef if $r->{rc} != 0;
    for my $line (split(/\n/, $r->{out})) {
        if (index($line, "$field:") == 0) {
            my $v = substr($line, length($field) + 1);
            $v =~ s/^\s+//;
            $v =~ s/\s+$//;
            return $v;
        }
    }
    return undef;
}

sub _wait_flag_down {
    my ($inst, $field, $timeout) = @_;
    $timeout //= 60;
    my $deadline = time() + $timeout;
    while (time() < $deadline) {
        my $v = _info_field($inst, 'persistence', $field);
        return 1 if defined $v && $v eq '0';
        sleep(0.5);
    }
    return 0;
}

sub _wait_bgsave      { return _wait_flag_down($_[0], 'rdb_bgsave_in_progress', $_[1]) }
sub _wait_aof_rewrite { return _wait_flag_down($_[0], 'aof_rewrite_in_progress', $_[1]) }

# Conteggio chiavi/db e DBSIZE (per la verifica post-restore).
sub _dataset_snapshot {
    my ($inst) = @_;
    return undef if !$inst;
    my $info = eval { _cli($inst, 'INFO', 'keyspace', { timeout => 10 }) };
    return undef if !$info || $info->{rc} != 0;
    my %keyspace;
    my $dbsize = 0;
    for my $line (split(/\n/, $info->{out})) {
        next if index($line, ':') < 0;
        next if $line =~ /^#/;
        my ($db, $fields) = split(/:/, $line, 2);
        my %entry;
        for my $pair (split(/,/, ($fields // ''))) {
            my ($k, $v) = split(/=/, $pair, 2);
            next if !defined $k;
            $k =~ s/^\s+//; $k =~ s/\s+$//;
            $v = defined $v ? $v : '';
            $v =~ s/^\s+//; $v =~ s/\s+$//;
            $entry{$k} = $v;
        }
        my $n = $entry{keys} // 0;
        $n = ($n =~ /^\d+$/) ? int($n) : 0;
        $keyspace{$db} = \%entry;
        $dbsize += $n;
    }
    return { dbsize => $dbsize, keyspace => \%keyspace };
}

# ---------------------------------------------------------------------------
# Elenco e lettura backup
# ---------------------------------------------------------------------------

sub _dir_entries {
    my ($dir) = @_;
    opendir(my $dh, $dir) or return ();
    my @e = sort grep { $_ ne '.' && $_ ne '..' } readdir($dh);
    closedir($dh);
    return @e;
}

sub list_backups {
    my ($inst_name) = @_;
    my @out;
    my $root = PVE::RedisManager::Paths::backup_dir();
    return \@out if !-d $root;

    for my $name (_dir_entries($root)) {
        next if $inst_name && $name ne $inst_name;
        my $d = "$root/$name";
        next if !-d $d;
        for my $bid (_dir_entries($d)) {
            my $bd = "$d/$bid";
            next if !-d $bd;
            my $meta_path = "$bd/meta.json";
            my $meta = {};
            if (-f $meta_path) {
                my $m = _read_json_file($meta_path);
                $meta = $m if $m;
            }
            my $total = 0;
            my $files = $meta->{files};
            if (ref $files eq 'HASH') {
                for my $f (values %$files) {
                    next if ref $f ne 'HASH';
                    $total += ($f->{size} // 0);
                }
            }
            my $fn = (ref $files eq 'HASH') ? [ sort keys %$files ] : [];
            my $integrity = (ref $meta->{integrity} eq 'HASH')
                ? $meta->{integrity} : {};
            push @out, {
                instance      => $name,
                id            => $bid,
                created       => $meta->{created},
                mode          => $meta->{mode},
                redis_version => $meta->{redis_version},
                comment       => ($meta->{comment} // ''),
                files         => $fn,
                size          => $total,
                verified      => ($integrity->{ok} ? JSON::PP::true : JSON::PP::false),
            };
        }
    }
    return \@out;
}

sub get_backup {
    my ($inst_name, $bid) = @_;

    # pveproxy gira con -T: $bid arriva dal parametro HTTP ed e' contaminato.
    # Il confronto con la regex non decontamina, quindi senza questa cattura
    # qualunque operazione che poi apre file (copy() in _copy_tree, open() su
    # meta.json) fallisce con "Insecure dependency in open". La riparazione
    # AOF non poteva quindi mai funzionare dal processo reale.
    #
    # La forma richiesta e' quella VERA di un id di backup
    # (b<YYYYMMDD>-<HHMMSS>-<6 hex>, vedi seq()). Accettare [A-Za-z0-9_.-]+
    # lasciava passare "." e "..": _instance_backup_dir costruisce
    # "$backup_dir/$inst/$bid", quindi con bid=".." il percorso diventava
    # ".../backups/<istanza>/.." cioe' la directory di TUTTI i backup, con
    # accesso a meta.json e ai file di altre istanze (verificato).
    ($bid) = "$bid" =~ /\A([A-Za-z0-9][A-Za-z0-9_.-]{0,127})\z/
        or _err("identificativo backup non valido");
    # Un componente "." o ".." (anche annidato) non e' mai un id valido:
    # si esclude confrontando i SEGMENTI, non con un match su '..' che
    # rifiuterebbe anche nomi legittimi come "a..b".
    for my $seg (split(m{/}, $bid)) {
        _err("identificativo backup non valido")
            if $seg eq '' || $seg eq '.' || $seg eq '..';
    }
    # Stessa regola per il nome istanza (che compone il percorso).
    ($inst_name) = "$inst_name" =~ /\A([A-Za-z0-9][A-Za-z0-9_.-]{0,62})\z/
        or _err("nome istanza non valido");
    for my $seg (split(m{/}, $inst_name)) {
        _err("nome istanza non valido")
            if $seg eq '' || $seg eq '.' || $seg eq '..';
    }

    my $bd = _instance_backup_dir($inst_name, $bid);
    _err("backup '$bid' non trovato per '$inst_name'") if !-d $bd;
    my $meta_path = "$bd/meta.json";
    my $meta = {};
    if (-f $meta_path) {
        my $m = _read_json_file($meta_path);
        $meta = $m if $m;
    }
    return ($bd, $meta);
}

# Verifica dei checksum dei file del backup (NON distruttiva).
# F-005: la verifica non modifica mai i file del backup. Per l'AOF viene
# eseguito un redis-check-aof di SOLA LETTURA; se il file risulta troncato
# lo segnala senza ripararlo (la riparazione e' repair_backup).
sub verify_backup {
    my ($inst_name, $bid) = @_;
    my ($bd, $meta) = get_backup($inst_name, $bid);

    my %results;
    my $ok = 1;
    my $files = (ref $meta->{files} eq 'HASH') ? $meta->{files} : {};

    for my $fn (sort keys %$files) {
        my $info = $files->{$fn};
        my $p = "$bd/$fn";
        if (!-f $p) {
            $results{$fn} = { ok => 0, error => 'file mancante' };
            $ok = 0;
            next;
        }
        my $actual = _sha256($p);
        my $expected = ref $info eq 'HASH' ? $info->{sha256} : undef;
        my $same = (defined $actual && defined $expected && $actual eq $expected) ? 1 : 0;
        $results{$fn} = {
            ok       => $same,
            expected => $expected,
            actual   => $actual,
        };
        $ok = 0 if !$same;
    }

    # verifica strutturale RDB (redis-check-rdb)
    my $rdb = "$bd/dump.rdb";
    if (-f $rdb) {
        my $checker = _which('redis-check-rdb');
        if ($checker) {
            my $r = _run([$checker, $rdb], { timeout => 60 });
            my $tail = substr(($r->{out} // '') . ($r->{err} // ''), -200);
            $results{'dump.rdb'} = {
                %{ $results{'dump.rdb'} // {} },
                rdb_check        => ($r->{rc} == 0 ? 1 : 0),
                rdb_check_output => $tail,
            };
            $ok = 0 if $r->{rc} != 0;
        }
    }

    # verifica AOF di sola lettura: MAI --fix sul backup (F-005)
    my $aof = "$bd/appendonlydir";
    if (-d $aof) {
        my $checker  = _which('redis-check-aof');
        my $manifest = "$aof/appendonly.aof.manifest";
        if ($checker && -f $manifest) {
            my $r = _run([$checker, $manifest], { timeout => 120 });
            my $tail = substr(($r->{out} // '') . ($r->{err} // ''), -200);
            $results{'appendonlydir'} = {
                aof_check        => ($r->{rc} == 0 ? 1 : 0),
                aof_check_output => $tail,
                note             => 'se aof_check=false il backup resta come '
                                  . 'copiato; usare la riparazione esplicita '
                                  . '(repair_backup)',
            };
            if ($r->{rc} != 0) {
                # il backup e' integro come copia (hash coerenti) ma l'AOF
                # ha una coda troncata: segnalato, non riparato qui
                $results{'appendonlydir'}{repairable} = JSON::PP::true;
            }
        }
    }

    return {
        instance => $inst_name,
        id       => $bid,
        ok       => ($ok ? JSON::PP::true : JSON::PP::false),
        files    => \%results,
    };
}

sub _walk_files {
    my ($dir) = @_;
    my @out;
    File::Find::find(
        {   no_chdir => 1,
            wanted   => sub {
                push @out, $File::Find::name if -f $File::Find::name;
            },
        },
        $dir,
    );
    return @out;
}

# Riparazione AOF esplicita e separata, MAI sul file originale (F-005).
sub repair_backup {
    my ($inst_name, $bid, $confirm) = @_;
    _err('conferma esplicita richiesta (confirm=true)') if !$confirm;

    return PVE::RedisManager::Store::locked_store(
        sub {
            my ($st) = @_;
            my ($bd, $meta) = get_backup($inst_name, $bid);
            my $aof      = "$bd/appendonlydir";
            my $manifest = "$aof/appendonly.aof.manifest";
            my $checker  = _which('redis-check-aof');
            _err('questo backup non contiene un AOF riparabile')
                if !(-d $aof && -f $manifest && $checker);

            # 1. copia di lavoro isolata (in /tmp, mai dentro il backup)
            my $work = PVE::RedisManager::Paths::tmp_dir()
                . '/prm-aof-fix-' . seq();
            make_path($work, { mode => 0700, error => \my $mkerr });
            _err("impossibile creare $work") if $mkerr && @$mkerr;
            my $work_aof = "$work/appendonlydir";
            my $wmanifest = "$work_aof/appendonly.aof.manifest";

            my $orig;
            my $result;
            my $ok = eval {
                _copy_tree($aof, $work_aof);

                # 2. fix sulla copia (conferma su stdin: lo strumento chiede
                # 'Continue? [y/N]' e non deve bloccare il manager)
                my $r = _run([$checker, '--fix', $wmanifest],
                    { timeout => 120, input => "y\n" });
                if ($r->{rc} != 0) {
                    my $tail = substr(($r->{out} // '') . ($r->{err} // ''), -300);
                    _err("riparazione AOF fallita: $tail");
                }

                # 3. verifica della copia riparata
                my $v = _run([$checker, $wmanifest], { timeout => 120 });
                if ($v->{rc} != 0) {
                    my $tail = substr(($v->{out} // '') . ($v->{err} // ''), -300);
                    _err("copia riparata non verificabile: $tail");
                }

                # 4. conserva l'originale e sostituisce con la copia riparata
                my $stamp = strftime('%Y%m%d-%H%M%S', localtime());
                $orig = "$aof.orig-$stamp";
                rename($aof, $orig) or _err("rename $aof -> $orig: $!");
                _copy_tree($work_aof, $aof);

                # 5. hash ricalcolati e metadati aggiornati
                my $files = (ref $meta->{files} eq 'HASH') ? { %{ $meta->{files} } } : {};
                for my $p (_walk_files($aof)) {
                    my $rel = $p;
                    $rel =~ s{^\Q$bd\E/}{};
                    $files->{$rel} = { sha256 => _sha256($p), size => _size($p) };
                }
                $meta->{files} = $files;
                $meta->{repair} = {
                    repaired_at      => now(),
                    original_kept_as => basename($orig),
                    check_after_fix  => JSON::PP::true,
                };
                $meta->{integrity} = {
                    ok          => JSON::PP::true,
                    verified_at => now(),
                    source      => 'repair_backup',
                };
                _write_json_file("$bd/meta.json", $meta)
                    or _err("impossibile aggiornare $bd/meta.json");

                $st->log_event('warning',
                    "istanza '$inst_name': backup $bid AOF riparato "
                    . "(originale conservato)");
                $result = {
                    repaired => JSON::PP::true,
                    instance => $inst_name,
                    id       => $bid,
                    original => basename($orig),
                };
                1;
            };
            my $e = $@;
            remove_tree($work, { error => \my $rmerr });
            die $e if !$ok;
            return $result;
        }
    );
}

# Copia ricorsiva di una directory preservando i symlink.
sub _copy_tree {
    my ($src, $dst) = @_;
    return 0 if !-d $src;
    # 2770 (setgid + gruppo scrivibile): i worker pveproxy girano come
    # www-data e devono poter modificare l'albero (repair, restore). Con
    # 0750 la directory era leggibile ma NON scrivibile dal gruppo, quindi
    # ogni operazione mutativa falliva con "Permission denied" su rename.
    #
    # ATTENZIONE: make_path applica la umask del processo al mode richiesto
    # (umask 022 su 02770 produce 0750), quindi il chmod esplicito non e'
    # opzionale: senza di esso il permesso richiesto non viene applicato.
    if (!-d $dst) {
        make_path($dst, { mode => 02770, error => \my $mkerr });
        chmod(02770, $dst) if -d $dst;
    }
    for my $e (_dir_entries($src)) {
        # Sotto -T i percorsi devono essere decontaminati prima di copy():
        # la cattura della regex produce una copia sicura.
        my ($safe_e) = "$e" =~ /\A([A-Za-z0-9_.-]+)\z/ or next;
        my $s = "$src/$safe_e";
        my $d = "$dst/$safe_e";
        if (-l $s) {
            my $target = readlink($s);
            unlink($d);
            symlink($target, $d);
        }
        elsif (-d $s) {
            _copy_tree($s, $d);
        }
        else {
            copy($s, $d);
            chmod((stat($s))[2] & 07777, $d);
        }
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Creazione backup
# ---------------------------------------------------------------------------

sub create_backup {
    my ($name, $mode, $comment) = @_;
    $mode    //= 'full';
    $comment //= '';
    _err("modalita' '$mode' non valida (full|rdb|aof)")
        if $mode ne 'full' && $mode ne 'rdb' && $mode ne 'aof';

    return PVE::RedisManager::Store::locked_store(
        sub {
            my ($st) = @_;
            my $inst = $st->data->{instances}{$name};
            _err("istanza '$name' non trovata") if !$inst;

            my $status = eval { PVE::RedisManager::Instances::status($st, $name) };
            my $active = ($status && ($status->{active} // '') eq 'active') ? 1 : 0;
            _err("istanza '$name' non attiva: avviarla per il backup") if !$active;

            my $bid = 'b' . seq();
            my $bd  = _instance_backup_dir($name, $bid);
            make_path($bd, { mode => 02770, error => \my $mkerr });
            # make_path applica la umask: serve il chmod esplicito.
            chmod(02770, $bd) if -d $bd;
            _err("impossibile creare $bd") if $mkerr && @$mkerr;

            my (%files, %triggers);

            # ---- RDB consistente: BGSAVE + attesa + copia
            if ($mode eq 'full' || $mode eq 'rdb') {
                _cli($inst, 'BGSAVE');
                my $ok = _wait_bgsave($inst);
                $triggers{bgsave_completed} = ($ok ? JSON::PP::true : JSON::PP::false);
                my $src = ($inst->{data_dir} // '') . '/dump.rdb';
                if (-f $src) {
                    my $dst = "$bd/dump.rdb";
                    copy($src, $dst);
                    $files{'dump.rdb'} = { sha256 => _sha256($dst), size => _size($dst) };
                }
            }

            # ---- AOF consistente (solo se abilitato)
            my $appendonly = 0;
            {
                my $lc = eval { PVE::RedisManager::Instances::live_config($st, $name) };
                if ($lc && ref $lc eq 'HASH') {
                    my $v = $lc->{appendonly};
                    $appendonly = (defined $v && lc("$v") eq 'yes') ? 1 : 0;
                }
            }
            if (($mode eq 'full' || $mode eq 'aof') && $appendonly) {
                _cli($inst, 'BGREWRITEAOF');
                my $ok = _wait_aof_rewrite($inst);
                $triggers{aof_rewrite_completed} =
                    ($ok ? JSON::PP::true : JSON::PP::false);
                my $src = ($inst->{data_dir} // '') . '/appendonlydir';
                if (-d $src) {
                    my $dst = "$bd/appendonlydir";
                    _copy_tree($src, $dst);
                    for my $p (_walk_files($dst)) {
                        my $rel = $p;
                        $rel =~ s{^\Q$bd\E/}{};
                        $files{$rel} = { sha256 => _sha256($p), size => _size($p) };
                    }
                }
            }
            elsif ($mode eq 'aof') {
                _err("istanza '$name': appendonly non abilitato, "
                    . "backup AOF non applicabile");
            }

            # ---- configurazione e ACL (sempre)
            for my $src_name ('redis.conf', 'users.acl') {
                my $src = ($inst->{conf_dir} // '') . "/$src_name";
                next if !-f $src;
                my $dst = "$bd/$src_name";
                copy($src, $dst);
                $files{$src_name} = { sha256 => _sha256($dst), size => _size($dst) };
            }

            # ---- dataset atteso (per la verifica post-restore)
            my $dataset = _dataset_snapshot($inst);

            my $meta = {
                format        => 2,
                instance      => $name,
                id            => $bid,
                created       => now(),
                mode          => $mode,
                redis_version => $inst->{version},
                binary        => $inst->{binary},
                comment       => $comment,
                files         => \%files,
                triggers      => \%triggers,
                persistence   => {
                    aof_included => ($appendonly ? JSON::PP::true : JSON::PP::false),
                    rdb_included => (exists $files{'dump.rdb'} ? JSON::PP::true : JSON::PP::false),
                },
                dataset => $dataset,
            };
            _write_json_file("$bd/meta.json", $meta)
                or _err("impossibile scrivere $bd/meta.json");
            chmod(02770, $bd);

            # ---- verifica immediata di integrita'
            my $ver = verify_backup($name, $bid);
            $meta->{integrity} = {
                ok          => $ver->{ok},
                verified_at => now(),
            };
            _write_json_file("$bd/meta.json", $meta)
                or _err("impossibile aggiornare $bd/meta.json");

            if (!$ver->{ok}) {
                remove_tree($bd, { error => \my $rmerr });
                _err('backup non integro dopo la verifica: ' . $JSON->encode($ver));
            }

            # ---- manifest SHA256SUMS (portabile, oltre a meta.json)
            my $sums = '';
            for my $fn (sort keys %files) {
                $sums .= (($files{$fn}{sha256} // '') . "  $fn\n");
            }
            _spew("$bd/SHA256SUMS", $sums);

            _trim_backups($st, $name);

            my $last;
            my $lerr = eval { $last = write_last_backup($name, $bid); 1 };
            if (!$lerr) {
                my $e = $@;
                $e =~ s/\s+$//;
                eval {
                    $st->log_event('warning',
                        "istanza '$name': LAST_BACKUP non aggiornato: $e");
                };
                $last = undef;
            }

            my $total = 0;
            $total += ($files{$_}{size} // 0) for keys %files;
            eval {
                $st->log_event('info',
                    "istanza '$name': backup $bid creato "
                    . "(mode=$mode, " . scalar(keys %files) . " file)");
            };

            return {
                instance    => $name,
                id          => $bid,
                created     => $meta->{created},
                mode        => $mode,
                files       => [ sort keys %files ],
                size        => $total,
                verified    => JSON::PP::true,
                last_backup => $last,
                dataset     => $dataset,
            };
        }
    );
}

# Retenzione backup per istanza.
# Priorita': backup_policy.keep dell'istanza, poi backup_keep globale
# (default 7). I backup rimossi dalla retention aggiornano LAST_BACKUP se
# lo indicavano.
sub _trim_backups {
    my ($st, $name) = @_;
    my $inst = $st->data->{instances}{$name} // {};
    my $policy = (ref $inst->{backup_policy} eq 'HASH') ? $inst->{backup_policy} : {};

    my $keep;
    if (defined $policy->{keep}) {
        $keep = $policy->{keep};
        $keep = 7 if !defined $keep || "$keep" !~ /^-?\d+$/;
        $keep = int($keep);
    }
    else {
        my $gk = $st->data->{settings}{backup_keep};
        $keep = (defined $gk && "$gk" =~ /^-?\d+$/) ? int($gk) : 7;
    }
    $keep = 1 if !defined $keep || $keep < 1;

    my $base = PVE::RedisManager::Paths::backup_dir() . "/$name";
    return 0 if !-d $base;

    my @entries = map { "$base/$_" } grep { -d "$base/$_" } _dir_entries($base);
    # i piu' recenti per mtime, in ordine decrescente
    @entries = sort { _mtime($b) <=> _mtime($a) } @entries;

    my @removed;
    for my $old (@entries[$keep .. $#entries]) {
        next if !defined $old;
        push @removed, basename($old);
        remove_tree($old, { error => \my $rmerr });
    }
    clear_last_backup_if($name, $_) for @removed;

    if (@removed) {
        eval {
            $st->log_event('info',
                "istanza '$name': retention backup (keep=$keep) "
                . "rimossi " . scalar(@removed));
        };
    }
    return scalar @removed;
}

sub delete_backup {
    my ($inst_name, $bid) = @_;
    return PVE::RedisManager::Store::locked_store(
        sub {
            my ($st) = @_;
            my ($bd, $meta) = get_backup($inst_name, $bid);
            remove_tree($bd, { error => \my $rmerr });
            clear_last_backup_if($inst_name, $bid);
            $st->log_event('warning',
                "istanza '$inst_name': backup $bid eliminato");
            # Deve essere un oggetto: le route dichiarano returns => object e
            # un valore scalare (JSON::PP::true) fa fallire il formatter di
            # pvesh con "Not a HASH reference", facendo abortire la
            # transazione e lasciando il backup sul disco.
            return {
                id       => $bid,
                instance => $inst_name,
                deleted  => JSON::PP::true,
            };
        }
    );
}

# ---------------------------------------------------------------------------
# Anteprima e ripristino
# ---------------------------------------------------------------------------

sub _version_parts {
    my ($v) = @_;
    return () if !defined $v || $v eq '';
    my @p = split(/\./, $v);
    return @p[0 .. 1] if @p >= 2;
    return @p;
}

sub _cmp_version_parts {
    my ($a, $b) = @_;
    my $n = scalar @$a > scalar @$b ? scalar @$a : scalar @$b;
    for my $i (0 .. $n - 1) {
        my $x = $i < scalar @$a ? ($a->[$i] // 0) : 0;
        my $y = $i < scalar @$b ? ($b->[$i] // 0) : 0;
        my $nx = ($x =~ /^-?\d+$/) ? int($x) : 0;
        my $ny = ($y =~ /^-?\d+$/) ? int($y) : 0;
        return $nx <=> $ny if $nx != $ny;
    }
    return 0;
}

sub preview_restore {
    my ($inst_name, $bid, $target) = @_;
    my ($bd, $meta) = get_backup($inst_name, $bid);
    my $ver = verify_backup($inst_name, $bid);
    my $st  = PVE::RedisManager::Store::get_store();
    my %compat;

    # F-005b: un backup SENZA file dati produrrebbe un dataset vuoto
    my @data_files = grep { $_ eq 'dump.rdb' || index($_, 'appendonlydir/') == 0 }
        keys %{ (ref $meta->{files} eq 'HASH') ? $meta->{files} : {} };
    if (!@data_files) {
        $compat{warning} =
            'il backup NON contiene file dati (dump.rdb/appendonlydir): '
          . 'il ripristino lascerebbe un dataset vuoto (consentito solo con '
          . 'allow_empty=true)';
    }

    if (defined $target && $target ne $inst_name) {
        $compat{target} = $target;
        $compat{new_instance} =
            exists $st->data->{instances}{$target} ? JSON::PP::false : JSON::PP::true;
        $compat{note} = 'il ripristino crea una NUOVA istanza dedicata '
                      . "(mai sovrascrittura di un'altra istanza)";
        if (exists $st->data->{instances}{$target}) {
            $compat{error} = "target gia' esistente: il ripristino non puo' "
                           . "sovrascrivere un'altra istanza";
        }
    }
    else {
        my $target_inst = $st->data->{instances}{$inst_name};
        my @backup_ver = _version_parts($meta->{redis_version});
        my @live_ver   = _version_parts($target_inst ? $target_inst->{version} : undef);
        if (@backup_ver && @live_ver) {
            my $c = _cmp_version_parts(\@backup_ver, \@live_ver);
            if ($c > 0) {
                $compat{error} =
                      'versione del backup (' . ($meta->{redis_version} // '') . ') '
                    . "piu' recente dell'istanza ("
                    . ($target_inst->{version} // '') . '): ripristino rifiutato';
            }
            elsif ($c < 0) {
                $compat{warning} =
                      'backup di Redis ' . ($meta->{redis_version} // '') . ' '
                    . 'su istanza ' . ($target_inst->{version} // '') . ': '
                    . "aggiornamento implicito all'avvio";
            }
        }
    }

    return {
        instance    => $inst_name,
        id          => $bid,
        meta        => {
            created       => $meta->{created},
            mode          => $meta->{mode},
            redis_version => $meta->{redis_version},
            files         => $meta->{files},
            comment       => ($meta->{comment} // ''),
        },
        data_files  => \@data_files,
        integrity   => $ver,
        compatibility => \%compat,
    };
}

sub restore_backup {
    my ($inst_name, $bid, $target, $confirm, $allow_empty) = @_;
    _err('conferma esplicita richiesta (confirm=true)') if !$confirm;

    my $preview = preview_restore($inst_name, $bid, $target);
    if ($preview->{compatibility}{error}) {
        _err('ripristino non compatibile: ' . $preview->{compatibility}{error});
    }
    if (!$preview->{integrity}{ok}) {
        _err('backup non integro: ripristino rifiutato');
    }
    if (!@{ $preview->{data_files} } && !$allow_empty) {
        _err('backup senza file dati: il ripristino produrrebbe un dataset '
            . 'vuoto; confermare esplicitamente con allow_empty=true');
    }
    if (defined $target && $target ne $inst_name) {
        return _restore_to_new($inst_name, $bid, $target);
    }
    return _restore_in_place($inst_name, $bid);
}

sub _verify_dataset {
    my ($instance_name, $meta) = @_;
    my $st = PVE::RedisManager::Store::get_store();
    my $inst = $st->data->{instances}{$instance_name};
    my $expected = $meta->{dataset};
    my $actual = $inst ? _dataset_snapshot($inst) : undef;

    my %out = (expected => $expected, actual => $actual, match => undef);
    if (!defined $expected || ref $expected ne 'HASH') {
        $out{note} = 'dataset atteso non registrato nel backup';
    }
    elsif (!defined $actual) {
        $out{note} = 'dataset attuale non leggibile';
    }
    else {
        my $e = ($expected->{dbsize} // 0);
        my $a = ($actual->{dbsize} // 0);
        $e = ($e =~ /^-?\d+$/) ? int($e) : 0;
        $a = ($a =~ /^-?\d+$/) ? int($a) : 0;
        my $match = ($e == $a) ? 1 : 0;
        $out{match} = ($match ? JSON::PP::true : JSON::PP::false);
        if (!$match) {
            $out{note} = "DBSIZE atteso " . ($expected->{dbsize} // '')
                       . ', effettivo ' . ($actual->{dbsize} // '');
        }
    }
    return \%out;
}

# Parser delle righe utente generate dal manager (formato users.acl).
# Le password restano hash SHA-256, mai in chiaro. La riga dell'utente
# default viene ignorata: il default della nuova istanza e' sempre quello
# generato con identita' propria.
sub parse_acl_users {
    my ($acl_text) = @_;
    my @users;
    for my $line (split(/\n/, (defined $acl_text ? $acl_text : ''))) {
        $line =~ s/^\s+//;
        $line =~ s/\s+$//;
        next if $line eq '' || $line =~ /^#/;
        my @parts = split(/\s+/, $line);
        next if scalar @parts < 2 || $parts[0] ne 'user';
        my $name = $parts[1];
        next if $name eq 'default';

        my $u = {
            name      => $name,
            on        => JSON::PP::true,
            password  => undef,
            keys      => [],
            channels  => [],
            commands  => '+@all',
            selectors => [],
            comment   => 'restored',
        };
        my $idx = 2;
        $idx++ if $idx < @parts && $parts[$idx] eq 'reset';
        if ($idx < @parts && ($parts[$idx] eq 'on' || $parts[$idx] eq 'off')) {
            $u->{on} = ($parts[$idx] eq 'on') ? JSON::PP::true : JSON::PP::false;
            $idx++;
        }
        if ($idx < @parts) {
            my $tok = $parts[$idx];
            if ($tok eq 'nopass') {
                $u->{nopass} = JSON::PP::true;
                $idx++;
            }
            elsif (length($tok) > 1 && ($tok =~ /^[#>]/)) {
                $u->{password} = substr($tok, 1);
                $idx++;
            }
            elsif (length($tok) == 64 && $tok =~ /^[0-9a-f]+$/) {
                $u->{password} = $tok;
                $idx++;
            }
        }
        my @cmds;
        while ($idx < @parts) {
            my $tok = $parts[$idx];
            if ($tok =~ /^~./) {
                push @{ $u->{keys} }, substr($tok, 1);
            }
            elsif ($tok =~ /^&./) {
                push @{ $u->{channels} }, substr($tok, 1);
            }
            elsif (index($tok, '(') == 0) {
                my $group = substr($tok, 1);
                while ($group !~ /\)$/ && $idx + 1 < @parts) {
                    $idx++;
                    $group .= ' ' . $parts[$idx];
                }
                # rimuove la parentesi di chiusura
                $group =~ s/\)$//;
                my %sel = (keys => [], channels => [], commands => '+@all');
                for my $t (split(/\s+/, $group)) {
                    if ($t =~ /^~./) {
                        push @{ $sel{keys} }, substr($t, 1);
                    }
                    elsif ($t =~ /^&./) {
                        push @{ $sel{channels} }, substr($t, 1);
                    }
                    else {
                        $sel{commands} = $t;
                    }
                }
                push @{ $u->{selectors} }, \%sel;
            }
            else {
                push @cmds, $tok;
            }
            $idx++;
        }
        $u->{commands} = join(' ', @cmds) if @cmds;
        push @users, $u;
    }
    return \@users;
}

# Imposta la proprieta' di un albero di file sull'utente di sistema
# dell'istanza (best effort: l'ambiente di test puo' non avere l'utente).
sub _chown_tree {
    my ($store, $dir, $user) = @_;
    return 0 if !$dir || !-d $dir;
    my $uid = ($user // '') ne '' ? (getpwnam($user))[2] : undef;
    my $gid = ($user // '') ne '' ? (getgrnam($user))[2] : undef;
    return 0 if !defined $uid && !defined $gid;
    for my $p (_walk_files($dir), $dir) {
        eval {
            chown(defined $uid ? $uid : -1, defined $gid ? $gid : -1, $p);
        };
    }
    return 1;
}

# Attende che l'istanza risponda (PING), con timeout.
sub _wait_ready {
    my ($store, $inst, $timeout) = @_;
    $timeout //= 15;
    my $name = ref $inst eq 'HASH' ? ($inst->{name} // '') : ($inst // '');
    my $deadline = time() + $timeout;
    while (time() < $deadline) {
        my $st = eval { PVE::RedisManager::Instances::status($store, $name) };
        return 1 if $st && ($st->{active} // '') eq 'active';
        sleep(0.5);
    }
    return 0;
}

sub _copy_files {
    my ($bd, $data_dir, $names) = @_;
    for my $fn (@$names) {
        my $s = "$bd/$fn";
        next if !-e $s;
        my $d = "$data_dir/$fn";
        if (-d $s) {
            remove_tree($d, { error => \my $rmerr }) if -e $d;
            _copy_tree($s, $d);
        }
        else {
            copy($s, $d);
        }
    }
    return 1;
}

# Ripristino in loco con rollback dei dati precedenti su errore.
sub _restore_in_place {
    my ($inst_name, $bid) = @_;
    return PVE::RedisManager::Store::locked_store(
        sub {
            my ($st) = @_;
            my $inst = $st->data->{instances}{$inst_name};
            _err("istanza '$inst_name' non trovata") if !$inst;
            my ($bd, $meta) = get_backup($inst_name, $bid);

            my $data_dir = $inst->{data_dir};
            my $status = eval { PVE::RedisManager::Instances::status($st, $inst_name) };
            my $was_active = ($status && ($status->{active} // '') eq 'active') ? 1 : 0;

            my $stamp = strftime('%Y%m%d-%H%M%S', localtime());
            my $aside = "$data_dir.restore-bak-$stamp";
            make_path($aside, { mode => 02770, error => \my $mkerr });
            chmod(02770, $aside) if -d $aside;
            _err("impossibile creare $aside") if $mkerr && @$mkerr;

            my $ok = eval {
                PVE::RedisManager::Instances::control($st, $inst_name, 'stop');

                # mette da parte i dati correnti (rollback)
                for my $fn (_dir_entries($data_dir)) {
                    my $p = "$data_dir/$fn";
                    rename($p, "$aside/$fn") or _err("rename $p: $!");
                }

                # copia i dati del backup
                _copy_files($bd, $data_dir, [ 'dump.rdb', 'appendonlydir' ]);
                _chown_tree($st, $data_dir, $inst->{system_user});
                $st->save();

                # avvio e verifica
                PVE::RedisManager::Instances::control($st, $inst_name, 'start');
                _wait_ready($st, $inst);
                my $info = PVE::RedisManager::Instances::live_info($st, $inst_name);
                _err('verifica post-restore fallita: istanza non risponde') if !$info;

                my $verify = _verify_dataset($inst_name, $meta);
                $st->log_event('warning',
                    "istanza '$inst_name': ripristinato backup $bid "
                    . "(precedente stato in $aside)");
                return {
                    restored     => JSON::PP::true,
                    instance     => $inst_name,
                    backup       => $bid,
                    rollback_dir => $aside,
                    verification => $verify,
                    info         => {
                        redis_version     => $info->{redis_version},
                        used_memory_human => $info->{used_memory_human},
                    },
                };
            };
            my $e = $@;

            if (!$ok) {
                # rollback dei dati precedenti
                eval {
                    PVE::RedisManager::Instances::control($st, $inst_name, 'stop');
                    for my $fn ('dump.rdb', 'appendonlydir') {
                        my $p = "$data_dir/$fn";
                        if (-d $p) {
                            remove_tree($p, { error => \my $rmerr });
                        }
                        elsif (-e $p) {
                            unlink($p);
                        }
                    }
                    for my $fn (_dir_entries($aside)) {
                        rename("$aside/$fn", "$data_dir/$fn");
                    }
                    _chown_tree($st, $data_dir, $inst->{system_user});
                    PVE::RedisManager::Instances::control($st, $inst_name, 'start');
                    _wait_ready($st, $inst);
                };
                $e =~ s/\s+$//;
                _err("ripristino fallito e dati precedenti ripristinati: $e");
            }
            return;
        }
    );
}

# Ripristino su una nuova istanza dedicata (mai su istanze esistenti).
# Viene ricreata anche configurazione e utenti ACL del backup, mantenendo
# l'IDENTITA' nuova (requirepass e utente default rigenerati, mai ereditati).
sub _restore_to_new {
    my ($inst_name, $bid, $target) = @_;
    return PVE::RedisManager::Store::locked_store(
        sub {
            my ($st) = @_;
            _err("target '$target' gia' esistente: il ripristino non "
                . "sovrascrive mai un'altra istanza")
                if exists $st->data->{instances}{$target};
            my $src = $st->data->{instances}{$inst_name};
            _err("istanza sorgente '$inst_name' non trovata") if !$src;
            my ($bd, $meta) = get_backup($inst_name, $bid);

            my $inst;
            my $ok = eval {
                my $spec = {
                    name        => $target,
                    binary      => $meta->{binary} // $src->{binary},
                    version     => $meta->{redis_version} // $src->{version},
                    port        => undef,
                    bind        => $src->{bind},
                    resources   => ($src->{resources} // {}),
                    description => "restore del backup $bid di $inst_name",
                };
                $inst = PVE::RedisManager::Instances::create_instance(
                    $st, $spec, { start => 0, enable => 0 });

                # 1. configurazione del backup con identita' della nuova istanza
                my $conf_bak = "$bd/redis.conf";
                if (-f $conf_bak) {
                    my $bak_text = _slurp($conf_bak) // '';
                    my $bak_conf = PVE::RedisManager::RedisConf->new(text => $bak_text);
                    # template della NUOVA istanza letto come TESTO
                    my $new_text = _slurp($inst->{conf_path}) // '';
                    my $new_conf = PVE::RedisManager::RedisConf->new(text => $new_text);

                    my %identity = map { $_ => 1 } @IDENTITY_DIRECTIVES;
                    # sovrascrive il modello base con le direttive del backup
                    for my $e (@{ $bak_conf->entries() }) {
                        next if ref $e ne 'HASH';
                        next if ($e->{kind} // '') ne 'directive';
                        my $n = $e->{name} // '';
                        next if $identity{$n} || $n eq 'include';
                        my $args = ref $e->{args} eq 'ARRAY'
                            ? join(' ', @{ $e->{args} }) : ($e->{value} // '');
                        $new_conf->set($n, $args);
                    }
                    # identita' NUOVA: percorsi, porta e requirepass
                    for my $n (@IDENTITY_DIRECTIVES) {
                        my $v = $new_conf->get($n);
                        $new_conf->delete($n) if !defined $v;
                    }
                    $new_conf->save($inst->{conf_path});
                    # Il conf ripristinato deve rispettare l'invariante
                    # root:<gruppo istanza> 0640. Uso l'helper condiviso:
                    # il vecchio "(getgrnam(...))[2]" in contesto lista e'
                    # fragile e lasciava il gruppo invariato se l'utente
                    # non esisteva ancora.
                    PVE::RedisManager::Instances::_fix_conf_ownership(
                        $inst->{conf_path}, $inst->{system_user});
                    chmod(0640, $inst->{conf_path});
                }

                # 2. utenti ACL del backup (escluso default)
                my $acl_bak = "$bd/users.acl";
                if (-f $acl_bak) {
                    $inst->{acl_users} =
                        parse_acl_users(_slurp($acl_bak) // '');
                    # write_acl_file richiede ($store, $name): la chiamata
                    # precedente passava solo $target, che finiva nella
                    # posizione di $store facendo fallire il restore con
                    # "Can't use string (...) as a HASH ref".
                    PVE::RedisManager::Acl::write_acl_file($st, $target);
                }

                # 3. dati del backup
                _copy_files($bd, $inst->{data_dir}, [ 'dump.rdb', 'appendonlydir' ]);
                _chown_tree($st, $inst->{data_dir}, $inst->{system_user});
                if ($src->{enabled}) {
                    $inst->{enabled} = JSON::PP::true;
                    $st->save();
                    PVE::RedisManager::Instances::control($st, $target, 'enable');
                }
                else {
                    $st->save();
                }

                # 4. avvio e verifica post-restore (risposta + dataset)
                PVE::RedisManager::Instances::control($st, $target, 'start');
                _wait_ready($st, $inst);
                my $info = PVE::RedisManager::Instances::live_info($st, $target);
                _err('verifica post-restore fallita: istanza non risponde') if !$info;

                my $verify = _verify_dataset($target, $meta);
                $st->log_event('warning',
                    "istanza '$target' creata dal backup $bid di '$inst_name'");
                return {
                    restored     => JSON::PP::true,
                    target       => $target,
                    source       => $inst_name,
                    backup       => $bid,
                    verification => $verify,
                    info         => {
                        redis_version     => $info->{redis_version},
                        used_memory_human => $info->{used_memory_human},
                    },
                };
            };
            my $e = $@;

            if (!$ok) {
                eval {
                    if (exists $st->data->{instances}{$target}) {
                        PVE::RedisManager::Instances::_delete_locked(
                            $st, $target, 0);
                    }
                };
                $e =~ s/\s+$//;
                _err("ripristino su '$target' fallito e annullato: $e");
            }
            return;
        }
    );
}

# ---------------------------------------------------------------------------
# Policy backup automatici: systemd timer per istanza (frequenza + retention)
# ---------------------------------------------------------------------------

sub _timer_unit         { return PVE::RedisManager::Paths::backup_timer_prefix() . $_[0] . '.timer' }
sub _timer_service_unit { return PVE::RedisManager::Paths::backup_timer_prefix() . $_[0] . '.service' }

sub _timer_paths {
    my ($name) = @_;
    my $dir = PVE::RedisManager::Paths::sys_unit_dir();
    return ("$dir/" . _timer_unit($name), "$dir/" . _timer_service_unit($name));
}

sub _systemctl {
    my (@args) = @_;
    my $sc = _which('systemctl');
    return { rc => -1, out => '', err => 'systemctl non disponibile' } if !$sc;
    return _run([ $sc, @args ], { timeout => 30 });
}

sub _timer_active {
    my ($name) = @_;
    my $r = _systemctl('is-active', _timer_unit($name));
    my $v = $r->{out} // '';
    $v =~ s/^\s+//; $v =~ s/\s+$//;
    return ($v eq 'active') ? 1 : 0;
}

sub _next_run {
    my ($name) = @_;
    my $r = _systemctl('show', _timer_unit($name),
        '-p', 'NextElapseUSecRealtime', '--value');
    my $v = $r->{out} // '';
    $v =~ s/^\s+//;
    $v =~ s/\s+$//;
    return undef if $v eq '' || $v eq '0';

    # Due formati possibili a seconda del tipo di timer:
    #  - microsecondi epoch (timer monotonic/relative): "1765336290000000"
    #  - data leggibile (timer OnCalendar): "Thu 2026-12-10 03:11:30 CET"
    # Il vecchio codice accettava solo il primo e scartava sempre il
    # secondo, lasciando next_run perennemente null per i backup OnCalendar.
    if ($v =~ /^\d+$/) {
        return strftime('%Y-%m-%dT%H:%M:%S', localtime(int($v / 1000000)));
    }

    my $epoch = _parse_systemd_datetime($v);
    return undef if !defined $epoch;
    return strftime('%Y-%m-%dT%H:%M:%S', localtime($epoch));
}

# Converte la data stampata da systemctl (es. "Thu 2026-12-10 03:11:30 CET"
# oppure "Thu 2026-12-10 03:11:30") in epoch locale. Restituisce undef se il
# formato non e' riconosciuto: non deve mai far fallire la lettura della policy.
sub _parse_systemd_datetime {
    my ($s) = @_;
    return undef if !defined $s;
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;
    return undef if length($s) > 64;

    # "[Giorno] YYYY-MM-DD HH:MM:SS [TZ]"
    return undef
        if $s !~ /^(?:\S+\s+)?(\d{4})-(\d{2})-(\d{2})\s+
                    (\d{2}):(\d{2}):(\d{2})(?:\s+\S+)?$/x;
    my ($Y, $M, $D, $h, $m, $sec) =
        ($1 + 0, $2 + 0, $3 + 0, $4 + 0, $5 + 0, $6 + 0);
    return undef if $M < 1 || $M > 12 || $D < 1 || $D > 31;
    return undef if $h > 23 || $m > 59 || $sec > 60;

    # systemctl stampa l'ora locale del nodo: timelocal la reinterpreta
    # nello stesso fuso, quindi la conversione resta coerente.
    my $epoch = eval { timelocal($sec, $m, $h, $D, $M - 1, $Y) };
    return undef if !defined $epoch;
    return $epoch;
}

sub get_backup_policy {
    my ($name) = @_;
    return PVE::RedisManager::Store::locked_store(
        sub {
            my ($st) = @_;
            my $inst = $st->data->{instances}{$name};
            _err("istanza '$name' non trovata") if !$inst;

            my %policy = (%{ (ref $inst->{backup_policy} eq 'HASH')
                             ? $inst->{backup_policy} : {} });
            $policy{enabled} = JSON::PP::false if !exists $policy{enabled};
            $policy{frequency} //= 'daily';
            $policy{mode} //= 'full';
            $policy{keep} = undef if !exists $policy{keep};
            $policy{timer} = _timer_unit($name);
            $policy{timer_active} =
                _timer_active($name) ? JSON::PP::true : JSON::PP::false;
            $policy{next_run} = _next_run($name);
            return \%policy;
        }
    );
}

# Accetta specifiche OnCalendar systemd ragionevoli (senza eseguirle).
sub _valid_calendar_spec {
    my ($spec) = @_;
    return 0 if !defined $spec || ref $spec || $spec eq '' || length($spec) > 256;
    return 0 if $spec =~ /[\n\r\0]/;

    my %known = map { $_ => 1 } qw(
        hourly daily weekly monthly yearly minutely quarterly semiannually
    );
    return 1 if $known{$spec};
    return 1 if $spec =~ /^\d{1,2}:\d{2}$/;

    # una specifica calendario deve contenere almeno un '*' o una cifra
    # (rifiuta parole arbitrarie come 'boh')
    return 0 if $spec !~ /[\d*]/;

    my @parts = split(/\s+/, $spec);
    for my $p (@parts) {
        return 0 if $p !~ /^[\w~.,*:\/\-]+(?:\(\w+\))?$/
                 && $p !~ /^\d{1,2}:\d{2}$/;
    }
    return scalar(@parts) ? 1 : 0;
}

sub validate_policy {
    my ($spec, $current) = @_;
    $spec //= {};
    $current = {} if !$current || ref $current ne 'HASH';

    # Un aggiornamento parziale deve PRESERVARE i campi non indicati.
    # Prima ogni scrittura ripartiva dai soli valori ricevuti, quindi un
    # "pvesh set --keep 8" (senza --enabled) riscriveva enabled=false e
    # DISATTIVAVA i backup automatici. Il merge rende l'API tollerante agli
    # aggiornamenti parziali, che e' il comportamento atteso sia da pvesh sia
    # da qualunque client.
    my $freq_raw = exists $spec->{frequency} ? $spec->{frequency}
                 : $current->{frequency};
    my $mode_raw = exists $spec->{mode} ? $spec->{mode}
                 : $current->{mode};
    my $freq = defined $freq_raw ? "$freq_raw" : 'daily';
    my $mode = defined $mode_raw ? "$mode_raw" : 'full';

    _err("modalita' backup '$mode' non valida (full|rdb|aof)")
        if $mode ne 'full' && $mode ne 'rdb' && $mode ne 'aof';
    _err("frequenza '$freq' non valida "
        . "(hourly|daily|weekly|OnCalendar=...)")
        if !exists $FREQUENCIES{$freq} && !_valid_calendar_spec($freq);

    # keep e' opzionale: assente significa "usa il backup_keep globale".
    # Solo un null esplicito lo azzera; la semplice omissione conserva quello
    # gia' memorizzato.
    my $keep;
    if (exists $spec->{keep}) { $keep = $spec->{keep} }
    elsif (exists $current->{keep}) { $keep = $current->{keep} }
    if (defined $keep) {
        _err('keep deve essere un intero 1-5000')
            if ref $keep || "$keep" !~ /^-?\d+$/;
        $keep = int($keep);
        _err('keep deve essere un intero 1-5000')
            if $keep < 1 || $keep > 5000;
    }

    # enabled: usa il valore inviato se presente, altrimenti conserva
    # quello corrente (default false solo alla prima creazione).
    my $enabled;
    if (exists $spec->{enabled}) {
        $enabled = $spec->{enabled} ? JSON::PP::true : JSON::PP::false;
    }
    elsif (exists $current->{enabled}) {
        $enabled = $current->{enabled} ? JSON::PP::true : JSON::PP::false;
    }
    else {
        $enabled = JSON::PP::false;
    }

    return {
        frequency => $freq,
        mode      => $mode,
        keep      => $keep,
        enabled   => $enabled,
    };
}

# Genera il contenuto di timer e service (funzione pura, testabile).
# Il service eredita gli override PRM_* attivi (test isolati, unit
# personalizzate): senza di essi il processo userebbe i prefissi di default
# e non troverebbe l'istanza corretta.
sub _render_timer_units {
    my ($name, $policy, $prm_home) = @_;
    my $freq     = $policy->{frequency} // 'daily';
    my $calendar = $FREQUENCIES{$freq} // $freq;
    my $mode     = $policy->{mode} // 'full';

    my $timer = <<"EOT";
[Unit]
Description=Backup automatico Redis istanza $name (pve-redis-manager)

[Timer]
OnCalendar=$calendar
RandomizedDelaySec=180
Persistent=true

[Install]
WantedBy=timers.target
EOT

    my @env_lines = ("Environment=PRM_HOME=$prm_home");
    for my $k (sort keys %ENV) {
        my $v = $ENV{$k};
        next if !defined $v || $v eq '';
        next if $k eq 'PRM_HOME';
        next if index($k, 'PRM_') != 0;
        push @env_lines, "Environment=$k=$v";
    }
    my $env_block = join("\n", @env_lines);

    my $service = <<"EOT";
[Unit]
Description=Esegue il backup pianificato dell'istanza Redis $name

[Service]
Type=oneshot
$env_block
ExecStart=$prm_home/bin/prm backup run $name --mode $mode
EOT

    return ($timer, $service);
}

sub _atomic_write_0644 {
    my ($path, $text) = @_;
    my $tmp = "$path.tmp";
    return 0 if !_spew($tmp, $text);
    return 0 if !rename($tmp, $path);
    chmod(0644, $path);
    return 1;
}

# Genera/aggiorna/rimuove il timer systemd coerente con la policy.
sub sync_backup_timer {
    my ($name) = @_;
    return PVE::RedisManager::Store::locked_store(
        sub {
            my ($st) = @_;
            my $inst = $st->data->{instances}{$name};
            _err("istanza '$name' non trovata") if !$inst;

            my $policy = (ref $inst->{backup_policy} eq 'HASH')
                ? $inst->{backup_policy} : {};
            my ($tpath, $spath) = _timer_paths($name);

            # disabilitato: rimuove le unit del timer se presenti
            if (!$policy->{enabled}) {
                if (-e $tpath || -e $spath) {
                    for my $u (_timer_unit($name), _timer_service_unit($name)) {
                        eval { _systemctl('stop', $u) };
                        eval { _systemctl('disable', $u) };
                    }
                    unlink($tpath) if -e $tpath;
                    unlink($spath) if -e $spath;
                    my $r = _systemctl('daemon-reload');
                    _err('systemctl daemon-reload fallito: ' . ($r->{err} // ''))
                        if $r->{rc} != 0;
                    eval {
                        $st->log_event('info',
                            "istanza '$name': timer backup rimosso");
                    };
                }
                return {
                    timer  => _timer_unit($name),
                    active => JSON::PP::false,
                };
            }

            my ($timer_text, $service_text) = _render_timer_units(
                $name, $policy, PVE::RedisManager::Paths::prm_home());

            my $changed = 0;
            for my $pair ([ $tpath, $timer_text ], [ $spath, $service_text ]) {
                my ($path, $text) = @$pair;
                my $old = -f $path ? (_slurp($path) // '') : '';
                if ($old ne $text) {
                    _atomic_write_0644($path, $text)
                        or _err("impossibile scrivere $path");
                    $changed = 1;
                }
            }
            if ($changed) {
                my $r = _systemctl('daemon-reload');
                _err('systemctl daemon-reload fallito: ' . ($r->{err} // ''))
                    if $r->{rc} != 0;
            }
            _systemctl('enable', _timer_unit($name));
            _systemctl('start', _timer_unit($name));

            eval {
                $st->log_event('info',
                    "istanza '$name': timer backup attivo "
                    . "(" . ($policy->{frequency} // '') . ", mode="
                    . ($policy->{mode} // '') . ")");
            };

            return {
                timer    => _timer_unit($name),
                active   => _timer_active($name) ? JSON::PP::true : JSON::PP::false,
                next_run => _next_run($name),
            };
        }
    );
}

# Salva la policy e (se sync) genera/rimuove il timer systemd.
sub set_backup_policy {
    my ($name, $spec, $sync) = @_;
    $sync = 1 if !defined $sync;

    return PVE::RedisManager::Store::locked_store(
        sub {
            my ($st) = @_;
            my $inst = $st->data->{instances}{$name};
            _err("istanza '$name' non trovata") if !$inst;

            # La validazione fa merge con la policy gia' memorizzata: un
            # aggiornamento parziale non deve azzerare i campi omessi
            # (in particolare 'enabled', che disattiverebbe i backup).
            my $current = (ref $inst->{backup_policy} eq 'HASH')
                ? $inst->{backup_policy} : {};
            my $policy = validate_policy($spec, $current);

            $inst->{backup_policy} = $policy;
            $st->save();

            if ($sync) {
                my $ok = eval { sync_backup_timer($name); 1 };
                if (!$ok) {
                    my $e = $@;
                    $e =~ s/\s+$//;
                    eval {
                        $st->log_event('error',
                            "istanza '$name': timer backup non applicato: $e");
                    };
                    _err("timer backup non applicato: $e");
                }
            }

            my $keep = defined $policy->{keep} ? "$policy->{keep}" : '';
            my $en   = $policy->{enabled} ? 'True' : 'False';
            eval {
                $st->log_event('info',
                    "istanza '$name': policy backup aggiornata "
                    . "(enabled=$en, frequency=$policy->{frequency}, "
                    . "mode=$policy->{mode}, keep=$keep)");
            };
            return get_backup_policy($name);
        }
    );
}

# Esegue subito il backup secondo la policy (usato dal timer e dall'API).
sub run_backup_once {
    my ($name, $mode, $comment) = @_;
    $comment //= 'timer';

    my $policy_mode = PVE::RedisManager::Store::locked_store(
        sub {
            my ($st) = @_;
            my $inst = $st->data->{instances}{$name};
            _err("istanza '$name' non trovata") if !$inst;
            my $p = (ref $inst->{backup_policy} eq 'HASH')
                ? $inst->{backup_policy} : {};
            return $p->{mode} // 'full';
        }
    );

    my $use_mode = defined $mode ? $mode : $policy_mode;
    my $result = create_backup($name, $use_mode, $comment);

    my $st = PVE::RedisManager::Store::get_store();
    eval {
        $st->log_event('info',
            "istanza '$name': backup schedulato eseguito ($use_mode)");
    };
    return $result;
}

1;
