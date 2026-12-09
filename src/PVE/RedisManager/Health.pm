package PVE::RedisManager::Health;
# Salute della persistenza delle istanze Redis: RDB, AOF, fsync, spazio.
#
# Controlli NON distruttivi eseguiti su richiesta (API/GUI) e periodicamente
# dal collettore metriche:
# - stato BGSAVE/AOF (INFO persistence): errori -> allarme critico;
# - coerenza appendonly (configurazione vs aof_enabled reale);
# - rischio perdita dati (scritture non salvate da troppo tempo senza AOF);
# - spazio insufficiente per snapshot/AOF (disco + margine 2x maxmemory);
# - probe di fsync nella directory dati (durevolezza reale del filesystem);
# - filesystem non adatto alla durabilita' (tmpfs/overlay/nfs) con
#   appendfsync always;
# - marker di errori di recovery nel log dell'istanza.
#
# Parita' funzionale con prm/health.py. Nessuna funzione di questo modulo
# scrive nella configurazione Redis, invia comandi mutativi o tocca i
# dataset: l'unica scrittura e' il file di prova del fsync, creato e
# immediatamente rimosso nella directory dati.

use strict;
use warnings;
use POSIX ();
use Time::HiRes ();
use JSON::PP ();

use PVE::RedisManager::Instances;

# Marker che indicano un errore reale di recovery nel log.
# NB: NON si usa "Background append only file rewriting" da solo: la stessa
# stringa compare anche in caso di SUCCESSO ("... rewriting started by pid N").
my @LOG_ERROR_MARKERS = (
    'Bad file format reading the append only file',
    'Error reading the append only file',
    'Unexpected end of file reading the append only file',
    'Short read or OOM loading DB',
    "Can't open the append-only file",
    'Fatal error loading the DB',
    'Error moving temp append only file',
    'Failed opening the RDB file',
    'Background append only file rewriting failed',
    'Background AOF rewrite terminated with error',
    'Background saving error',
    'Background saving terminated with error',
    'Aborting the rewrite because the write failed',
    'MISCONF Redis is configured to save RDB snapshots',
);

my @NON_DURABLE_FS = qw(tmpfs ramfs nfs nfs4 overlay fuse fuse.sshfs cifs);

# livelli: info < warning < critical
my %RANK = (info => 0, warning => 1, critical => 2);

sub log_error_markers { return [ @LOG_ERROR_MARKERS ] }
sub non_durable_fs { return [ @NON_DURABLE_FS ] }

# ---------------------------------------------------------------------------
# Letture
# ---------------------------------------------------------------------------

# Esegue redis-cli sull'istanza. Restituisce (rc, stdout, stderr).
sub _cli {
    my ($inst, @args) = @_;
    return PVE::RedisManager::Instances::redis_cli($inst, @args);
}

sub info_dict {
    my ($store, $name) = @_;
    my $inst = eval { PVE::RedisManager::Instances::get_instance($store, $name) };
    return undef if !$inst;
    my ($rc, $out) = _cli($inst, 'INFO');
    return undef if $rc != 0;

    my %info;
    for my $line (split(/\n/, $out // '')) {
        next if $line =~ /^#/;
        my ($k, $v) = split(/:/, $line, 2);
        next if !defined $v;
        $k =~ s/^\s+//; $k =~ s/\s+$//;
        $v =~ s/^\s+//; $v =~ s/\s+$//;
        $info{$k} = $v;
    }
    return \%info;
}

sub _num {
    my ($info, $field, $default) = @_;
    $default = 0 if !defined $default;
    my $v = $info->{$field};
    return $default if !defined $v || $v eq '';
    return $v =~ /^-?\d+(?:\.\d+)?$/ ? $v + 0 : $default;
}

# Filesystem del mount che contiene $data_dir, letto da /proc/mounts.
# Restituisce (mountpoint, fstype) oppure undef.
sub fs_of {
    my ($data_dir) = @_;
    return undef if !defined $data_dir || $data_dir eq '';
    # Il percorso va normalizzato: un '/' finale produrrebbe confronti errati.
    my $dir = $data_dir;
    $dir =~ s{/+$}{};
    $dir = '/' if $dir eq '';

    open(my $fh, '<', '/proc/mounts') or return undef;
    my ($best_mp, $best_fs);
    while (my $line = <$fh>) {
        my @parts = split(' ', $line);
        next if scalar(@parts) < 3;
        my $mp = $parts[1];
        # /proc/mounts usa \040 per gli spazi nei percorsi
        $mp =~ s/\\040/ /g;
        my $mpn = $mp;
        $mpn =~ s{/+$}{};
        $mpn = '/' if $mpn eq '';

        my $in;
        if ($mpn eq '/') {
            # ATTENZIONE: qui il riferimento Python ha un difetto. Con
            # mountpoint '/' costruisce '//' e la condizione
            #   data_dir.startswith(mp + os.sep)
            # non e' mai vera, quindi _fs_of restituisce None anche quando il
            # filesystem e' perfettamente identificabile (caso reale: / e' zfs
            # ma il Python riporta filesystem=null). Poiche' il valore
            # alimenta il controllo PRS-010 (appendfsync=always su tmpfs/nfs),
            # replicare il difetto disattiverebbe quel controllo: si usa la
            # semantica corretta, cioe' "tutto sta sotto /".
            $in = 1;
        } else {
            $in = ($dir eq $mpn || index($dir . '/', $mpn . '/') == 0) ? 1 : 0;
        }
        next if !$in;
        if (!defined $best_mp || length($mpn) > length($best_mp)) {
            ($best_mp, $best_fs) = ($mpn, $parts[2]);
        }
    }
    close($fh);
    return defined $best_mp ? [ $best_mp, $best_fs ] : undef;
}

# Scrive e sincronizza un file di prova: latenza ed esito del fsync.
# Il file ha nome prefissato e viene SEMPRE rimosso; non tocca dati Redis.
sub fsync_probe {
    my ($data_dir) = @_;
    return { ok => JSON::PP::false, error => 'data_dir assente' }
        if !defined $data_dir || $data_dir eq '';

    require File::Path;
    eval { File::Path::make_path($data_dir) if !-d $data_dir };

    require File::Temp;
    my ($fh, $path) = eval {
        File::Temp::tempfile('.prm-fsync-probe-XXXXXX', DIR => $data_dir)
    };
    if (!$fh) {
        my $e = $@;
        $e =~ s/\s+$//;
        return { ok => JSON::PP::false, error => $e };
    }

    my $ok = eval {
        print $fh 'x' x 4096 or die "scrittura fallita: $!\n";
        $fh->flush;
        my $t0 = Time::HiRes::time();
        # fsync reale sul descrittore
        $fh->sync or die "fsync fallito: $!\n";
        my $dt = (Time::HiRes::time() - $t0) * 1000.0;
        close($fh);
        unlink($path);
        return { ok => JSON::PP::true, latency_ms => sprintf('%.2f', $dt) + 0 };
    };
    if (!$ok) {
        my $e = $@;
        eval { close($fh) };
        eval { unlink($path) };
        $e =~ s/\s+$//;
        return { ok => JSON::PP::false, error => $e };
    }
    return { ok => JSON::PP::true, latency_ms => 0 };
}

# Marker di errore presenti nella coda del log dell'istanza (ultimi 64 KiB).
sub log_recovery_markers {
    my ($inst) = @_;
    my $logfile;
    if (defined $inst->{log_dir} && $inst->{log_dir} ne '') {
        $logfile = "$inst->{log_dir}/$inst->{name}.log";
    }
    return [] if !defined $logfile || !-f $logfile;

    open(my $fh, '<:raw', $logfile) or return [];
    my $size = -s $fh;
    my $start = $size > 65536 ? $size - 65536 : 0;
    seek($fh, $start, 0);
    my $tail = '';
    if ($start < $size) {
        local $/ = undef;
        $tail = <$fh> // '';
    }
    close($fh);
    # i byte non validi non devono impedire il confronto
    $tail =~ s/[\x00]//g;

    my @found;
    for my $m (@LOG_ERROR_MARKERS) {
        push @found, $m if index($tail, $m) >= 0;
    }
    return \@found;
}

# ---------------------------------------------------------------------------
# Valutazione
# ---------------------------------------------------------------------------

# Valutazione completa della persistenza dell'istanza (sola lettura).
sub check {
    my ($store, $name) = @_;
    my $inst = PVE::RedisManager::Instances::get_instance($store, $name);

    my $st = eval { PVE::RedisManager::Instances::status($store, $name) };
    my $active = ($st && ($st->{active} // '') eq 'active') ? 1 : 0;

    my @alerts;
    my $add = sub {
        my ($code, $level, $message, $detail) = @_;
        push @alerts, { code => $code, level => $level,
                        message => $message, detail => $detail };
    };

    my $out = {
        instance => $name,
        active   => $active ? JSON::PP::true : JSON::PP::false,
        rdb      => {},
        aof      => {},
        space    => {},
        fsync    => {},
        alerts   => \@alerts,
    };

    # --- CONFLITTI DI PORTA ---
    # verify_port_conflicts() esisteva ma non era chiamata da nessuno: due
    # istanze registrate sullo stesso numero di porta nello Store non
    # producevano alcun avviso. Il secondo servizio non parte (bind rifiutato)
    # e l'utente vedeva solo un "start fallito" generico, senza capire che il
    # conflitto era con un'altra istanza.
    my $conflicts = eval {
        PVE::RedisManager::Instances::verify_port_conflicts($store);
    } // [];
    for my $c (@$conflicts) {
        next if $c->{a} ne $name && $c->{b} ne $name;
        my $other = $c->{a} eq $name ? $c->{b} : $c->{a};
        $add->('PRS-008', 'critical',
               "porta $c->{port} in conflitto con l'istanza '$other'",
               { port => $c->{port}, other => $other });
    }

    if (!$active) {
        $add->('PRS-007', 'info',
               'istanza non attiva: persistenza non valutabile');
        $out->{status} = 'unknown';
        return $out;
    }

    my $info = info_dict($store, $name) // {};

    # --- RDB ---
    $out->{rdb} = {
        rdb_last_bgsave_status      => $info->{rdb_last_bgsave_status},
        rdb_changes_since_last_save => int(_num($info, 'rdb_changes_since_last_save')),
        rdb_last_save_time          => $info->{rdb_last_save_time},
        rdb_bgsave_in_progress      => $info->{rdb_bgsave_in_progress},
    };
    if (defined $info->{rdb_last_bgsave_status}
        && $info->{rdb_last_bgsave_status} eq 'err') {
        $add->('PRS-001', 'critical',
               'errore BGSAVE RDB: i backup/snapshot falliscono',
               "rdb_last_bgsave_status=$info->{rdb_last_bgsave_status}");
    }

    # --- AOF ---
    $out->{aof} = {
        aof_enabled              => $info->{aof_enabled},
        aof_last_write_status    => $info->{aof_last_write_status},
        aof_last_bgrewrite_status => $info->{aof_last_bgrewrite_status},
        aof_current_size         => $info->{aof_current_size},
    };
    if (defined $info->{aof_last_write_status}
        && $info->{aof_last_write_status} eq 'err') {
        $add->('PRS-002', 'critical',
               'errore di scrittura/fsync AOF: scritture a rischio',
               "aof_last_write_status=$info->{aof_last_write_status}");
    }
    if (defined $info->{aof_last_bgrewrite_status}
        && $info->{aof_last_bgrewrite_status} eq 'err') {
        $add->('PRS-003', 'critical',
               'errore BGREWRITEAOF: riscrittura AOF fallita',
               "aof_last_bgrewrite_status=$info->{aof_last_bgrewrite_status}");
    }

    my $cfg = eval { PVE::RedisManager::Instances::live_config($store, $name) } || {};
    if ($cfg && %$cfg) {
        my $want_aof = (defined $cfg->{appendonly}
                        && lc("$cfg->{appendonly}") eq 'yes') ? 1 : 0;
        my $have_aof = (defined $info->{aof_enabled}
                        && "$info->{aof_enabled}" eq '1') ? 1 : 0;
        if ($want_aof && !$have_aof) {
            $add->('PRS-005', 'warning',
                   'appendonly=yes in configurazione ma AOF non attivo a runtime',
                   'aof_enabled=0 (riavvio necessario o AOF non caricato)');
        }
        if (!$want_aof && $have_aof) {
            $add->('PRS-005', 'warning',
                   'AOF attivo a runtime ma appendonly=no in configurazione');
        }
        $out->{aof}{appendfsync} = $cfg->{appendfsync};
        $out->{aof}{appendonly_configured} = $cfg->{appendonly};
    }

    # rischio perdita dati: scritture non salvate e nessun AOF
    if (!_num($info, 'aof_enabled')
        && _num($info, 'rdb_changes_since_last_save') > 0) {
        my $last = (defined $info->{rdb_last_save_time}
                    && $info->{rdb_last_save_time} =~ /^-?\d+(?:\.\d+)?$/)
                   ? $info->{rdb_last_save_time} + 0 : 0;
        my $age = $last ? Time::HiRes::time() - $last : 0;
        if ($age > 6 * 3600) {
            $add->('PRS-006', 'warning',
                   'scritture non salvate da >6h e AOF disattivo: rischio perdita dati',
                   'rdb_changes_since_last_save='
                 . (defined $info->{rdb_changes_since_last_save}
                    ? $info->{rdb_changes_since_last_save} : '')
                 . ', ultimo salvataggio ' . int($age / 3600) . 'h fa');
        }
    }

    # --- Spazio su disco (margine per snapshot/AOF) ---
    my $data_dir = $inst->{data_dir} // '';
    my $maxmem = int(_num($info, 'maxmemory'));
    if ($data_dir ne '' && -d $data_dir) {
        my $dfbin = PVE::RedisManager::Instances::_which('df');
        my $space;
        if (defined $dfbin) {
            my ($rc, $outdf) = PVE::RedisManager::Instances::_capture(
                $dfbin, '-B1', '--output=size,used,avail', $data_dir);
            if ($rc == 0) {
                my @lines = grep { /\S/ } split(/\n/, $outdf);
                if (defined $lines[1]) {
                    my @f = split(' ', $lines[1]);
                    if (scalar(@f) >= 3 && !grep { $_ !~ /^\d+$/ } @f[0 .. 2]) {
                        $space = { total => int($f[0]), used => int($f[1]),
                                   free => int($f[2]) };
                    }
                }
            }
        }
        if ($space) {
            $out->{space} = $space;
            my $needed = $maxmem > 0 ? 2 * $maxmem : 0;
            $needed = 1024 ** 3 if $needed < 1024 ** 3;
            if ($space->{free} < $needed) {
                $add->('PRS-004', 'critical',
                       'spazio insufficiente per snapshot/AOF',
                       'free=' . int($space->{free} / 1024 ** 2) . 'M, richiesto ~'
                     . int($needed / 1024 ** 2) . 'M (2x maxmemory)');
            } elsif ($space->{free} < 2 * $needed) {
                $add->('PRS-004', 'warning',
                       'spazio ridotto per snapshot/AOF',
                       'free=' . int($space->{free} / 1024 ** 2)
                     . 'M, margine consigliato ' . int(2 * $needed / 1024 ** 2) . 'M');
            } elsif ($space->{total} && $space->{free} < $space->{total} * 0.10) {
                $add->('PRS-004', 'warning',
                       'spazio libero sotto il 10% del filesystem',
                       'free=' . int($space->{free} / 1024 ** 2) . 'M / total='
                     . int($space->{total} / 1024 ** 2) . 'M');
            }
        } else {
            $out->{space} = { error => 'spazio non rilevabile' };
        }
    }

    # --- Durabilita' reale: fs + probe di fsync ---
    my $fs = $data_dir ne '' ? fs_of($data_dir) : undef;
    $out->{fsync} = {
        filesystem => ($fs ? $fs->[1] : undef),
        mountpoint => ($fs ? $fs->[0] : undef),
    };
    my $fsync_policy = (defined $cfg->{appendfsync} && $cfg->{appendfsync} ne '')
                       ? $cfg->{appendfsync} : $info->{appendfsync};
    $out->{fsync}{appendfsync} = $fsync_policy;

    if (defined $fsync_policy && $fsync_policy eq 'always' && $fs) {
        my %nondurable = map { $_ => 1 } @NON_DURABLE_FS;
        if ($nondurable{ $fs->[1] // '' }) {
            $add->('PRS-010', 'warning',
                   'appendfsync=always su filesystem non durevole: nessuna '
                 . 'garanzia contro la perdita di alimentazione',
                   "fstype=$fs->[1] su $fs->[0]");
        }
    }
    if (defined $fsync_policy && $fsync_policy eq 'always') {
        my $probe = fsync_probe($data_dir);
        $out->{fsync}{probe} = $probe;
        if (!$probe->{ok}) {
            $add->('PRS-009', 'critical',
                   'probe fsync fallito nella directory dati', $probe->{error});
        } elsif (($probe->{latency_ms} // 0) > 250) {
            $add->('PRS-009', 'warning',
                   'fsync lento (>250ms): latenza di scrittura degradata',
                   "latency_ms=$probe->{latency_ms}");
        }
    }

    # --- Marker di problemi di recovery nel log ---
    for my $m (@{ log_recovery_markers($inst) }) {
        $add->('PRS-008', 'critical',
               'marker di errore di recovery/caricamento nel log', $m);
    }

    # Stato complessivo: il livello piu' alto fra gli allarmi.
    my $status = 'ok';
    for my $a (@alerts) {
        my $r = $RANK{ $a->{level} } // 0;
        $status = $a->{level} if $r > ($RANK{$status} // 0);
    }
    $out->{status} = $status;

    return $out;
}

# Valutazione compatta per tutte le istanze (dashboard).
sub overview {
    my ($store, $limit) = @_;
    $limit = 100 if !defined $limit;
    my @out;
    for my $name (sort keys %{ $store->{data}{instances} // {} }) {
        my $h = eval { check($store, $name) };
        if (!$h) {
            my $e = $@;
            $e =~ s/\s+$//;
            push @out, { instance => $name, active => undef,
                         status => 'unknown',
                         alerts => [ { code => 'PRS-000', level => 'warning',
                                       message => 'valutazione fallita',
                                       detail => $e } ] };
            next;
        }
        my @slice = @{ $h->{alerts} }[ 0 .. ($#{ $h->{alerts} } < $limit - 1
                                             ? $#{ $h->{alerts} } : $limit - 1) ];
        @slice = () if !@{ $h->{alerts} };
        push @out, { instance => $name, active => $h->{active},
                     status => $h->{status}, alerts => \@slice };
    }
    return \@out;
}

1;
