package PVE::RedisManager::Store;

# Store persistente del manager: stato istanze, profili, workload, utenti.
# Porting 1:1 di prm/storage.py.
#
# File JSON atomico con lock, permessi 0600 (contiene hash credenziali ACL).
#
# Garanzie:
#  - scrittura atomica: file temporaneo nello stesso filesystem, flush + fsync,
#    rename atomico;
#  - lock flock per ogni operazione di persistenza;
#  - copia di backup .bak mantenuta dopo ogni replace;
#  - recupero da file corrotto: .bak prima, poi stato iniziale (il file
#    corrotto viene conservato come .corrupt-<ts> per diagnosi);
#  - reload() esplicito per il modello cross-process.

use strict;
use utf8;
use warnings;

use Fcntl qw(:flock O_RDWR O_CREAT);
use File::Copy qw(copy move);
use JSON::PP;
use POSIX qw(strftime);

use PVE::RedisManager::Paths;
use PVE::RedisManager::Lock;

my $JSON = JSON::PP->new->utf8->canonical->pretty;

# Stato iniziale. Le chiavi sono ordinate perché la serializzazione canonica
# deve produrre lo stesso risultato del json.dump(sort_keys=True).
sub default_state {
    return {
        version   => 1,
        instances => {},
        profiles  => {},
        workloads => {},
        users     => {},
        settings  => {
            bind           => PVE::RedisManager::Paths::default_bind(),
            port           => PVE::RedisManager::Paths::default_port(),
            default_binary => undef,
            pve_host       => '127.0.0.1',
            pve_port       => 8006,
            history_keep   => 50,
            backup_keep    => 7,
        },
        changes => {},
        logs    => [],
    };
}

# Deep copy via serializzazione: isola il default dallo stato usato.
sub _deep_copy {
    my ($v) = @_;
    return $JSON->decode($JSON->encode($v));
}

sub _read_json_file {
    my ($path) = @_;
    open(my $fh, '<', $path) or return (undef, "impossibile aprire: $!");
    local $/ = undef;
    my $txt = <$fh>;
    close($fh);
    return (undef, 'file vuoto') if !defined $txt || $txt eq '';
    my $data = eval { $JSON->decode($txt) };
    return (undef, $@ || 'JSON non valido') if $@;
    return ($data, undef);
}

# Scrittura atomica: tmp nello stesso filesystem, flush, fsync, rename.
# Permessi 0660 e gruppo www-data: lo store contiene gli hash delle ACL, quindi
# resta chiuso agli altri utenti, ma deve essere leggibile e scrivibile sia da
# root (manutenzione) sia da www-data (API in-process dentro pveproxy).
sub _atomic_write {
    my ($path, $data) = @_;
    my $tmp = "$path.tmp";
    open(my $fh, '>', $tmp) or die "impossibile creare $tmp: $!\n";
    binmode($fh);
    print {$fh} $JSON->encode($data) or die "scrittura $tmp fallita: $!\n";
    $fh->flush() if $fh->can('flush');
    eval { $fh->sync() } if $fh->can('sync');
    close($fh) or die "chiusura $tmp fallita: $!\n";
    rename($tmp, $path) or die "rename $tmp -> $path fallito: $!\n";
    chmod(0660, $path);
    return 1;
}

# Lock esclusivo su file per l'operazione di persistenza.
sub _locked {
    my ($path, $code) = @_;
    PVE::RedisManager::Paths::ensure_dirs();
    my $lock_path = "$path.lock";
    # 0660 + gruppo www-data: il lock deve essere apribile sia da root
    # (manutenzione) sia da www-data (API eseguita dentro pveproxy).
    sysopen(my $lf, $lock_path, O_RDWR | O_CREAT, 0660)
        or die "impossibile aprire $lock_path: $!\n";
    chmod(0660, $lock_path);
    flock($lf, LOCK_EX);
    my @ret;
    my $ok = eval {
        if (wantarray) { @ret = $code->(); } else { $ret[0] = $code->(); }
        1;
    };
    my $err = $@;
    flock($lf, LOCK_UN);
    close($lf);
    die $err if !$ok;
    return wantarray ? @ret : $ret[0];
}

sub new {
    my ($class, $path) = @_;
    $path = PVE::RedisManager::Paths::store_file() if !defined $path;
    my $self = bless { path => $path, data => undef }, $class;
    $self->load();
    return $self;
}

# Conserva il file corrotto e registra l'evento senza ricorsione.
sub _note_recovery {
    my ($self, $msg, $err) = @_;
    my $ts = strftime('%Y%m%d-%H%M%S', localtime());
    eval { move($self->{path}, $self->{path} . ".corrupt-$ts") };
    $self->{data}->{logs} //= [];
    push @{ $self->{data}->{logs} }, {
        ts      => strftime('%Y-%m-%dT%H:%M:%S', localtime()),
        level   => 'error',
        message => $msg,
        detail  => "$err",
    };
    return 1;
}

sub load {
    my ($self) = @_;
    PVE::RedisManager::Paths::ensure_dirs();
    my $path = $self->{path};

    _locked($path, sub {
        if (-f $path) {
            my ($data, $err) = _read_json_file($path);
            if (!defined $data) {
                # recupero: prima la copia .bak, poi stato iniziale
                my $bak = "$path.bak";
                if (-f $bak) {
                    my ($bdata, $berr) = _read_json_file($bak);
                    if (defined $bdata) {
                        $self->{data} = $bdata;
                        $self->_note_recovery(
                            'store corrotto, recuperato da .bak', $err);
                    } else {
                        $self->{data} = undef;
                        $err = $berr if defined $berr;
                    }
                }
                if (!defined $self->{data}) {
                    $self->{data} = _deep_copy(default_state());
                    $self->_note_recovery(
                        'store corrotto e .bak non valido: stato iniziale',
                        $err);
                }
            } else {
                $self->{data} = $data;
            }

            if (ref($self->{data}) ne 'HASH') {
                $self->{data} = _deep_copy(default_state());
            }

            # backfill top-level E ANNIDATO (F-009)
            my $def = default_state();
            for my $k (keys %$def) {
                my $v = $def->{$k};
                if (ref($v) eq 'HASH' && ref($self->{data}->{$k}) eq 'HASH') {
                    for my $sk (keys %$v) {
                        $self->{data}->{$k}->{$sk} = $v->{$sk}
                            if !exists $self->{data}->{$k}->{$sk};
                    }
                } elsif (!exists $self->{data}->{$k}) {
                    $self->{data}->{$k} = _deep_copy($v);
                }
            }
        } else {
            $self->{data} = _deep_copy(default_state());
            _atomic_write($path, $self->{data});
        }
        1;
    });
    return $self;
}

sub reload {
    my ($self) = @_;
    $self->load();
    return $self;
}

sub save {
    my ($self) = @_;
    PVE::RedisManager::Paths::ensure_dirs();
    my $path = $self->{path};

    _locked($path, sub {
        _atomic_write($path, $self->{data});
        # il .bak rispecchia SEMPRE l'ultimo stato valido scritto
        my $bak = "$path.bak";
        eval {
            copy($path, $bak) or die "copia fallita: $!";
            my $ok = open(my $dst, '>>', $bak);
            if ($ok) {
                eval { $dst->sync() };
                close($dst);
            }
            chmod(0660, $bak);
            1;
        };
        1;
    });
    return $self;
}

sub data { return $_[0]->{data} }
sub path { return $_[0]->{path} }

sub log_event {
    my ($self, $level, $message, %extra) = @_;
    my %entry = (
        ts      => strftime('%Y-%m-%dT%H:%M:%S', localtime()),
        level   => $level,
        message => $message,
    );
    @entry{ keys %extra } = values %extra;
    $self->{data}->{logs} //= [];
    push @{ $self->{data}->{logs} }, \%entry;
    # mantiene gli ultimi 500 eventi (equivale a del logs[:-500])
    if (@{ $self->{data}->{logs} } > 500) {
        splice(@{ $self->{data}->{logs} }, 0,
               @{ $self->{data}->{logs} } - 500);
    }
    $self->save();
    return \%entry;
}

# ---------------------------------------------------------------------------
# Singleton con refresh automatico cross-process
# ---------------------------------------------------------------------------

my $STORE;
my $STORE_MTIME;

# Azzera la cache di processo. Serve ai test che puntano PRM_DATA_HOME a una
# sandbox: senza reset il primo get_store() resterebbe agganciato al file
# precedente. Non usare in produzione salvo cambio di configurazione.
sub reset_cache {
    $STORE = undef;
    $STORE_MTIME = undef;
    return;
}

sub get_store {
    my $path = PVE::RedisManager::Paths::store_file();

    if (!defined $STORE) {
        $STORE = new(__PACKAGE__, $path);
        $STORE_MTIME = (stat($STORE->{path}))[9];
        return $STORE;
    }

    # Dentro un lock di mutazione il refresh è DISATTIVATO: il reload
    # invaliderebbe i riferimenti già ottenuti dai chiamanti annidati.
    return $STORE if PVE::RedisManager::Lock::held();

    my $mt = (stat($STORE->{path}))[9];
    if (defined $mt && (!defined $STORE_MTIME || $mt != $STORE_MTIME)) {
        $STORE->reload();
        $STORE_MTIME = (stat($STORE->{path}))[9];
    }
    return $STORE;
}

# Store con lock di mutazione e ricaricamento dallo stato reale del disco.
# Il reload avviene SOLO all'acquisizione più esterna.
sub locked_store {
    my ($code) = @_;
    my $lock = PVE::RedisManager::Lock::acquire();
    my $st;
    my @ret;
    my $ok = eval {
        # get_store() e reload() stanno DENTRO l'eval: se leggono un file
        # illeggibile o incontrano un errore di I/O, prima morivano fuori
        # dal blocco protetto e Lock::release() non veniva mai chiamato.
        # Il refcount di processo restava a 1, quindi ogni successiva
        # mutazione dello stesso processo credeva di possedere gia' il lock
        # e procedeva NON protetta, mentre altri processi restavano bloccati
        # fino al timeout.
        $st = get_store();
        $st->reload() if $lock->{outermost};
        if (wantarray) { @ret = $code->($st); } else { $ret[0] = $code->($st); }
        1;
    };
    my $err = $@;
    PVE::RedisManager::Lock::release($lock);
    die $err if !$ok;
    return wantarray ? @ret : $ret[0];
}

1;
