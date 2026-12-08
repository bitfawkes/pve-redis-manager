#!/usr/bin/perl
# Test di parità Store: Perl vs Python su file reali in directory isolate.
use strict;
use warnings;
use Test::More;
use lib 'src';

use File::Temp qw(tempdir);
use File::Path qw(make_path);
use JSON::PP;
use Digest::SHA qw(sha256_hex);

# Directory isolata: non tocchiamo mai var/ di produzione.
# PRM_HOME deve essere impostata PRIMA del caricamento dei moduli,
# perché i percorsi sono calcolati all'import.
my $dir = tempdir(CLEANUP => 1);
$ENV{PRM_HOME} = $dir;
make_path("$dir/var");

require PVE::RedisManager::Store;

my $store_path = "$dir/var/store.json";

# ---------------------------------------------------------------------------
# 1. Creazione da zero: il JSON deve essere identico a Python
# ---------------------------------------------------------------------------
my $st = PVE::RedisManager::Store->new($store_path);
ok(-f $store_path, 'store.json creato');
my $mode = (stat($store_path))[2] & 07777;
# 0660: root (manutenzione) e www-data (API in pveproxy) devono poter
# leggere e scrivere lo store; gli altri utenti restano esclusi.
is(sprintf('%04o', $mode), '0660', 'permessi 0660 (root+www-data)');

my $perl_content = do { local (@ARGV, $/) = ($store_path); <> };
my $py_content = `./venv/bin/python -c "
import sys, json, os, tempfile
sys.path.insert(0, '.')
d = sys.argv[1]
os.makedirs(os.path.join(d,'var'), exist_ok=True)
import importlib
import prm.paths as P
P.PRM_HOME = d
P.VAR = os.path.join(d,'var'); P.STORE = os.path.join(d,'var','store.json')
P.ETC = os.path.join(d,'etc'); P.CAPS_DIR = os.path.join(d,'var','caps')
P.HISTORY_DIR = os.path.join(d,'var','history'); P.TMP_DIR = os.path.join(d,'var','tmp')
P.LOG_DIR = os.path.join(d,'var','log')
import prm.storage as S
S.DEFAULT_STATE['settings']['bind'] = P.DEFAULT_BIND
S.DEFAULT_STATE['settings']['port'] = P.DEFAULT_PORT
st = S.Store(P.STORE)
sys.stdout.write(open(P.STORE).read())
" '$dir'`;
is($perl_content, $py_content, 'JSON iniziale identico byte-per-byte a Python');

# ---------------------------------------------------------------------------
# 2. Scrittura + rilettura
# ---------------------------------------------------------------------------
$st->{data}->{instances}->{koinium} = { port => 6400, bind => '127.0.0.1' };
$st->save();
is($st->{data}->{instances}->{koinium}->{port}, 6400, 'dato in memoria');
ok(-f "$store_path.bak", '.bak creato dopo save');

my $st2 = PVE::RedisManager::Store->new($store_path);
is($st2->{data}->{instances}->{koinium}->{port}, 6400, 'persistenza su disco');
is($st2->{data}->{instances}->{koinium}->{bind}, '127.0.0.1', 'bind persistito');

# ---------------------------------------------------------------------------
# 3. Backfill annidato (F-009)
# ---------------------------------------------------------------------------
my $partial = { version => 1, instances => {}, settings => { bind => 'x' } };
open(my $fh, '>', $store_path); print {$fh} JSON::PP->new->canonical->encode($partial); close($fh);
unlink("$store_path.bak");
my $st3 = PVE::RedisManager::Store->new($store_path);
is($st3->{data}->{settings}->{bind}, 'x', 'valore esistente conservato');
is($st3->{data}->{settings}->{history_keep}, 50, 'chiave annidata backfillata');
is($st3->{data}->{settings}->{backup_keep}, 7, 'settings.backup_keep backfillato');
ok(exists $st3->{data}->{profiles}, 'chiave top-level backfillata');

# ---------------------------------------------------------------------------
# 4. Recupero da corrotto con .bak valido
# ---------------------------------------------------------------------------
open(my $f2, '>', "$store_path.bak");
print {$f2} JSON::PP->new->canonical->encode(
    { version => 1, instances => { recovered => { port => 6401 } },
      profiles => {}, workloads => {}, users => {},
      settings => { bind => '127.0.0.1', port => 8383, default_binary => undef,
                    pve_host => '127.0.0.1', pve_port => 8006,
                    history_keep => 50, backup_keep => 7 },
      changes => {}, logs => [] });
close($f2);
open(my $f3, '>', $store_path); print {$f3} '{ JSON ROTTO'; close($f3);
my $st4 = PVE::RedisManager::Store->new($store_path);
is($st4->{data}->{instances}->{recovered}->{port}, 6401, 'recupero da .bak');
is($st4->{data}->{logs}->[-1]->{level}, 'error', 'evento di recupero registrato');
is($st4->{data}->{logs}->[-1]->{message}, 'store corrotto, recuperato da .bak',
   'messaggio di recupero identico a Python');
my @corrupt = glob("$store_path.corrupt-*");
is(scalar @corrupt, 1, 'file corrotto conservato come .corrupt-<ts>');

# ---------------------------------------------------------------------------
# 5. Recupero senza .bak -> stato iniziale
# ---------------------------------------------------------------------------
unlink "$store_path.bak", @corrupt;
open(my $f4, '>', $store_path); print {$f4} 'ancora rotto'; close($f4);
my $st5 = PVE::RedisManager::Store->new($store_path);
is($st5->{data}->{version}, 1, 'stato iniziale ripristinato');
is($st5->{data}->{logs}->[-1]->{message},
   'store corrotto e .bak non valido: stato iniziale', 'messaggio identico');

# ---------------------------------------------------------------------------
# 6. log_event + troncamento a 500
# ---------------------------------------------------------------------------
my $st6 = PVE::RedisManager::Store->new($store_path);
$st6->{data}->{logs} = [];
for my $i (1 .. 600) { $st6->log_event('info', "evento $i") }
is(scalar @{ $st6->{data}->{logs} }, 500, 'log troncato a 500');
is($st6->{data}->{logs}->[-1]->{message}, 'evento 600', 'ultimo evento');
is($st6->{data}->{logs}->[0]->{message}, 'evento 101', 'primo conservato');
like($st6->{data}->{logs}->[0]->{ts}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/,
     'formato timestamp identico a Python');

# ---------------------------------------------------------------------------
# 7. Lock: mutua esclusione reale tra processi
# ---------------------------------------------------------------------------
require PVE::RedisManager::Lock;
ok(!PVE::RedisManager::Lock::held(), 'lock non detenuto');
my $h1 = PVE::RedisManager::Lock::acquire();
ok(PVE::RedisManager::Lock::held(), 'lock acquisito');
ok(PVE::RedisManager::Lock::is_outermost(), 'prima acquisizione è outermost');
my $h2 = PVE::RedisManager::Lock::acquire();   # rientro
ok(!$h2->{outermost}, 'rientro non è outermost');
PVE::RedisManager::Lock::release($h2);
ok(PVE::RedisManager::Lock::held(), 'lock ancora detenuto dopo release interna');
PVE::RedisManager::Lock::release($h1);
ok(!PVE::RedisManager::Lock::held(), 'lock rilasciato');

# contesa reale su un altro processo.
# fork() in Perl eredita i descrittori (inclusi i duplicati interni del
# filehandle), rendendo fragile qualunque prova basata sullo stesso fd.
# Si verificano quindi due fatti indipendenti:
#   1) il kernel registra realmente un FLOCK in scrittura sull'inode;
#   2) un processo esterno che chiude i fd ereditati, apre il file e prova
#      flock -n, viene BLOCCATO finche il lock e detenuto e riesce dopo.
my $lock_dir = "$dir/var/locks";
make_path($lock_dir);
my $held = PVE::RedisManager::Lock::acquire();
ok(PVE::RedisManager::Lock::held(), 'lock detenuto dal padre');

my $lock_ino = (stat("$lock_dir/op-mutate.lock"))[1];
my @kernel_held = grep { /\b$lock_ino\b/ && /FLOCK\s+ADVISORY\s+WRITE/ }
                  split /\n/, `cat /proc/locks`;
ok(scalar(@kernel_held) == 1,
   "kernel registra FLOCK ADVISORY WRITE sull'inode $lock_ino")
    or diag("inode $lock_ino assente in /proc/locks");

# Il probe e' un processo bash indipendente. Il fd su cui il padre detiene
# il flock viene chiuso esplicitamente tramite il valore passato in $2,
# prima di aprire il file: e' l'unico modo per non ereditare il lock.
my $probe = "$dir/probe.sh";
open(my $pf, '>', $probe);
print {$pf} "#!/bin/bash\n";
print {$pf} 'exec {hold}>&1' . "\n";
print {$pf} 'eval "exec $2>&-" 2>/dev/null' . "\n";
print {$pf} 'exec 9<>"$1"' . "\n";
print {$pf} 'if flock -n 9; then echo ACQUIRED; else echo BLOCKED; fi >&$hold' . "\n";
close($pf);
chmod(0755, $probe);

my $outfile = "$dir/probe.result";
my $lockfile = "$lock_dir/op-mutate.lock";

sub run_probe {
    my ($script, $file, $fd, $out) = @_;
    unlink $out;
    my $err = "$dir/probe.err";
    open(my $HOLD, '>', $out) or return '';
    my $pid = fork();
    return '' if !defined $pid;
    if (!$pid) {
        require POSIX;
        open(STDOUT, '>&', $HOLD);
        # chiude ogni fd reale >2 tranne lo stdout appena duplicato
        my $keep = fileno(STDOUT);
        for my $f (glob("/proc/$$/fd/*")) {
            (my $n = $f) =~ s{.*/}{};
            next if !$n || $n < 3 || $n == $keep;
            POSIX::close($n);
        }
        exec($script, $file, $fd);
        POSIX::_exit(97);
    }
    close($HOLD);
    waitpid($pid, 0);
    return '' if !-f $out;
    local (@ARGV, $/) = ($out);
    my $t = <> // '';
    $t =~ s{\s+$}{};
    return $t;
}

my $lfd = fileno($held->{fh});
my $result = run_probe($probe, $lockfile, $lfd, $outfile);
is($result, 'BLOCKED', 'processo esterno bloccato mentre il lock e detenuto');

PVE::RedisManager::Lock::release($held);
ok(!PVE::RedisManager::Lock::held(), 'lock rilasciato dal padre');

my $result2 = run_probe($probe, $lockfile, '', $outfile);
is($result2, 'ACQUIRED', 'processo esterno acquisisce dopo il rilascio');

done_testing();
