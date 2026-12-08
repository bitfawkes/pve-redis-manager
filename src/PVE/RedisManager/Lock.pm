package PVE::RedisManager::Lock;

# Lock operazionali interprocesso per le mutazioni del manager.
# Porting 1:1 di prm/lock.py.
#
# Un UNICO lock globale di mutazione protegge il ciclo leggi-modifica-scrivi
# sullo store JSON tra processi distinti (API manager, CLI 'prm', script):
#  - flock esclusivo su file (rilascio automatico alla morte del processo);
#  - timeout di acquisizione con errore esplicito;
#  - rientro sicuro per chiamate annidate nello stesso processo/thread
#    (es. create_instance -> control).

use strict;
use utf8;
use warnings;

use Fcntl qw(:flock O_RDWR O_CREAT F_GETFD F_SETFD FD_CLOEXEC);
use File::Path qw(make_path);

use PVE::RedisManager::Paths;

my $LOCK_SCOPE = 'op-mutate';
my $TIMEOUT    = 20.0;    # timeout acquisizione mutazioni (secondi)
my $RETRY      = 0.05;    # intervallo di retry (secondi)

my $REFCOUNT = 0;         # rientro annidato per processo
my $OUTERMOST = 0;

# Acquisisce il lock globale di mutazione. Rientrante.
# Restituisce un handle hash:
#   { fh => $fh, outermost => 0|1, refcount => n }
sub acquire {
    if ($REFCOUNT > 0) {
        $REFCOUNT++;
        return { outermost => 0, refcount => $REFCOUNT, fh => undef };
    }

    PVE::RedisManager::Paths::ensure_dirs();

    my $lock_dir = PVE::RedisManager::Paths::lock_dir();
    make_path($lock_dir, { mode => 0750 }) if !-d $lock_dir;

    my $lock_path = "$lock_dir/$LOCK_SCOPE.lock";
    # 0660 + gruppo www-data: lock condiviso tra root e pveproxy (www-data).
    sysopen(my $fh, $lock_path, O_RDWR | O_CREAT, 0660)
        or die "impossibile aprire $lock_path: $!\n";
    chmod(0660, $lock_path);
    # FD_CLOEXEC: il lock non deve propagarsi ai processi figli via exec.
    eval {
        my $flags = fcntl($fh, F_GETFD, 0);
        fcntl($fh, F_SETFD, $flags | FD_CLOEXEC) if defined $flags;
    };

    my $deadline = time() + $TIMEOUT;
    while (1) {
        if (flock($fh, LOCK_EX | LOCK_NB)) {
            last;
        }
        if (time() >= $deadline) {
            close($fh);
            die "timeout lock di mutazione: operazione concorrente "
              . "in corso (ritentare)\n";
        }
        select(undef, undef, undef, $RETRY);
    }

    $REFCOUNT = 1;
    $OUTERMOST = 1;
    return { outermost => 1, refcount => 1, fh => $fh };
}

# Rilascia il lock. Solo la chiusura più esterna libera il file.
sub release {
    my ($lock) = @_;
    $REFCOUNT-- if $REFCOUNT > 0;
    if ($REFCOUNT <= 0) {
        $REFCOUNT = 0;
        my $fh = $lock->{fh};
        if ($fh) {
            flock($fh, LOCK_UN);
            close($fh);
            $lock->{fh} = undef;
        }
        $OUTERMOST = 0;
    }
    return 1;
}

# Indica se il lock di mutazione è attualmente detenuto da questo processo.
sub held { return $REFCOUNT > 0 ? 1 : 0 }

# Indica se l'acquisizione corrente è quella più esterna.
sub is_outermost { return $OUTERMOST ? 1 : 0 }

# Esegue un blocco sotto lock di mutazione.
#   PVE::RedisManager::Lock::with_lock(sub { ... });
sub with_lock {
    my ($code, @args) = @_;
    my $lock = acquire();
    my @ret;
    my $ok = eval {
        if (wantarray) {
            @ret = $code->(@args);
        } else {
            $ret[0] = $code->(@args);
        }
        1;
    };
    my $err = $@;
    release($lock);
    die $err if !$ok;
    return wantarray ? @ret : $ret[0];
}

1;
