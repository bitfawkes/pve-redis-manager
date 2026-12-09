#!/usr/bin/perl
# locked_store deve rilasciare il lock anche quando get_store/reload muoiono.
#
# Difetto reale: in Store::locked_store le chiamate a get_store() e
# reload() stavano FUORI dal blocco eval. Se una delle due falliva (file
# di stato illeggibile, errore di I/O, permessi), l'eccezione usciva dalla
# funzione senza che Lock::release() venisse mai eseguito.
# Conseguenze nel processo:
#   - $REFCOUNT restava a 1, quindi Lock::held() continuava a rispondere
#     "vero" e ogni mutazione successiva dello stesso processo procedeva
#     SENZA acquisire il lock, credendosi gia' protetta;
#   - gli altri processi restavano bloccati fino al timeout di 20s.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

my $tmp = tempdir(CLEANUP => 1);
$ENV{PRM_DATA_HOME}    = File::Spec->catdir($tmp, 'home');
$ENV{PRM_SYS_UNIT_DIR} = File::Spec->catdir($tmp, 'units');
make_path(File::Spec->catdir($ENV{PRM_DATA_HOME}, 'var'));

require PVE::RedisManager::Store;
require PVE::RedisManager::Lock;

# PRE: il lock non e' detenuto
ok(!PVE::RedisManager::Lock::held(), 'pre: nessun lock detenuto');

# Si forza get_store() a morire, simulando un errore di I/O reale.
no warnings 'redefine';
my $orig = \&PVE::RedisManager::Store::get_store;
local *PVE::RedisManager::Store::get_store = sub {
    die "errore I/O simulato\n";
};

my $ok = eval { PVE::RedisManager::Store::locked_store(sub { 1 }); 1 };
ok(!$ok, 'locked_store propaga l\'eccezione');
like($@, qr/errore I\/O simulato/, 'l\'errore originale non viene mascherato');

# Il punto del test: dopo l'eccezione il lock DEVE essere libero.
ok(!PVE::RedisManager::Lock::held(),
    'il lock NON resta detenuto dopo l\'eccezione');

# E il processo deve poter riacquisire immediatamente, senza timeout.
{
    local *PVE::RedisManager::Store::get_store = $orig;
    my $again = eval { PVE::RedisManager::Lock::with_lock(sub { 42 }); };
    is($again, 42, 'il lock e\' riacquisibile subito dopo l\'errore');
    ok(!PVE::RedisManager::Lock::held(), 'rilasciato anche al secondo giro');
}

# Un errore DENTRO il blocco deve comunque rilasciare il lock.
{
    local *PVE::RedisManager::Store::get_store = $orig;
    my $boom = eval { PVE::RedisManager::Store::locked_store(sub { die "boom\n" }); 1 };
    ok(!$boom, 'eccezione dentro il blocco propagata');
    ok(!PVE::RedisManager::Lock::held(), 'lock rilasciato anche su errore nel blocco');
}

done_testing();
