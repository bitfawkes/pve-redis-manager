#!/usr/bin/perl
# Test di parita' fra PVE::RedisManager::Updates/Health e i riferimenti Python.
#
# REGOLE DI SICUREZZA:
# - Updates: solo comandi di lettura (dpkg-query, apt-cache policy, dpkg
#   --compare-versions). Nessun pacchetto viene installato o modificato.
# - Health: check() e' in sola lettura su Redis. Il probe fsync scrive UN
#   file temporaneo con nome prefissato nella directory indicata e lo rimuove
#   subito: nei test si usa una directory temporanea, MAI quella di
#   produzione.
# - Nessuna istanza Redis viene creata, fermata o modificata.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";

use File::Temp ();
use File::Path ();
use JSON::PP ();

my $tmp = File::Temp::tempdir(CLEANUP => 1);
File::Path::make_path("$tmp/var", "$tmp/etc", "$tmp/data", "$tmp/log");
$ENV{PRM_HOME} = $tmp;

require PVE::RedisManager::Updates;
require PVE::RedisManager::Health;

# ---------------------------------------------------------------------------
# Updates
# ---------------------------------------------------------------------------
{
    PVE::RedisManager::Updates::reset_cache();

    my $st = PVE::RedisManager::Updates::redis_status(1);
    is(ref $st, 'HASH', 'redis_status: restituisce un hash');
    is($st->{package}, 'redis-server', 'redis_status: pacchetto');
    like($st->{installed}, qr/^\d/, 'redis_status: versione installata presente');
    like($st->{candidate}, qr/^\d/, 'redis_status: candidata presente');
    # REGRESSIONE M27: il backend deve restituire un BOOLEANO JSON, non 0/1.
    # Il frontend confronta con === true / === false; con il numero 0 nessuno
    # dei due test passa e la UI mostra "Stato aggiornamenti sconosciuto".
    ok(defined $st->{update_available},
       'redis_status: update_available definito');
    my $is_bool = ref($st->{update_available}) eq 'JSON::PP::Boolean';
    ok($is_bool,
       'M27: update_available e\' un booleano JSON (non 0/1 numerico)');
    is(JSON::PP::is_bool($st->{update_available}), 1,
       'M27: update_available serializza come true/false');

    # state e' presente e coerente con update_available
    ok(defined $st->{state}, 'M27: campo state presente');
    my %stati_validi = map { $_ => 1 } qw(
        update_available up_to_date not_installed unknown);
    ok($stati_validi{ $st->{state} },
       "M27: state valido (" . ($st->{state} // 'undef') . ')');
    if ($st->{state} eq 'update_available') {
        is(JSON::PP::is_bool($st->{update_available}) &&
           $st->{update_available} ? 1 : 0, 1,
           'M27: state=update_available <-> update_available true');
    } elsif ($st->{state} eq 'up_to_date') {
        ok(!$st->{update_available},
           'M27: state=up_to_date <-> update_available false');
    } else {
        ok(!defined $st->{update_available},
           'M27: state non determinabile <-> update_available undef');
        ok(defined $st->{reason} && $st->{reason} ne '',
           'M27: stato non determinabile fornisce reason diagnostica');
    }

    # cache: la seconda chiamata senza force restituisce lo stesso oggetto
    my $st2 = PVE::RedisManager::Updates::redis_status(0);
    is($st2->{installed}, $st->{installed}, 'redis_status: cache riutilizzata');

    # force ricalcola
    PVE::RedisManager::Updates::reset_cache();
    my $st3 = PVE::RedisManager::Updates::redis_status(1);
    is($st3->{candidate}, $st->{candidate}, 'redis_status: force ricalcola');

    # confronto versioni: stessi esiti di `dpkg --compare-versions`
    my @casi = (
        [ '5:8.0.2-3+deb13u3', '5:8.0.2-3+deb13u1', 1 ],
        [ '1.0', '1.0', 0 ],
        [ '1.0', '2.0', 0 ],
        [ '2.0', '1.0', 1 ],
    );
    for my $c (@casi) {
        my ($a, $b, $atteso) = @$c;
        my $dpkg = PVE::RedisManager::Instances::_which('dpkg');
        my ($rc) = PVE::RedisManager::Instances::_capture(
            $dpkg, '--compare-versions', $a, 'gt', $b);
        is($rc == 0 ? 1 : 0, $atteso, "dpkg --compare-versions $a gt $b");
    }

    # pacchetto inesistente: installed e candidate indefiniti
    is(PVE::RedisManager::Updates::installed_version('pacchetto-inesistente-xyz'),
       undef, 'installed_version: pacchetto assente -> undef');
}

# ---------------------------------------------------------------------------
# Health: dati statici
# ---------------------------------------------------------------------------
{
    my $m = PVE::RedisManager::Health::log_error_markers();
    ok(scalar(@$m) >= 14, 'log_error_markers: almeno 14 marker');
    my %has = map { $_ => 1 } @$m;
    ok($has{'Failed opening the RDB file'}, 'marker: RDB');
    ok($has{'Background saving error'}, 'marker: BGSAVE');
    ok($has{'Background AOF rewrite terminated with error'},
       'marker: BGREWRITEAOF');
    # il marker positivo NON deve essere presente da solo
    ok(!$has{'Background append only file rewriting'},
       'marker: la stringa di successo AOF non e\' un errore');

    my $nd = PVE::RedisManager::Health::non_durable_fs();
    my %nd = map { $_ => 1 } @$nd;
    ok($nd{tmpfs}, 'non_durable_fs: tmpfs');
    ok($nd{nfs}, 'non_durable_fs: nfs');
    ok($nd{overlay}, 'non_durable_fs: overlay');
    ok(!$nd{zfs}, 'non_durable_fs: zfs non elencato');
    ok(!$nd{ext4}, 'non_durable_fs: ext4 non elencato');
}

# ---------------------------------------------------------------------------
# Health: _num
# ---------------------------------------------------------------------------
{
    my $info = { a => '42', b => '3.5', c => '', d => 'abc' };
    is(PVE::RedisManager::Health::_num($info, 'a'), 42, '_num: intero');
    is(PVE::RedisManager::Health::_num($info, 'b'), 3.5, '_num: decimale');
    is(PVE::RedisManager::Health::_num($info, 'c'), 0, '_num: vuoto -> 0');
    is(PVE::RedisManager::Health::_num($info, 'd'), 0, '_num: non numerico -> 0');
    is(PVE::RedisManager::Health::_num($info, 'manca'), 0, '_num: assente -> 0');
    is(PVE::RedisManager::Health::_num($info, 'manca', 7), 7, '_num: default');
}

# ---------------------------------------------------------------------------
# Health: fs_of (incluso il caso mountpoint '/')
# ---------------------------------------------------------------------------
{
    my $r = PVE::RedisManager::Health::fs_of('/');
    ok($r, "fs_of('/'): identificato");
    is($r->[0], '/', "fs_of('/'): mountpoint");

    my $t = PVE::RedisManager::Health::fs_of('/tmp');
    ok($t, "fs_of('/tmp'): identificato");

    is(PVE::RedisManager::Health::fs_of(''), undef, 'fs_of: stringa vuota');
    is(PVE::RedisManager::Health::fs_of(undef), undef, 'fs_of: undef');
}

# ---------------------------------------------------------------------------
# Health: fsync_probe su directory temporanea
# ---------------------------------------------------------------------------
{
    my $dir = "$tmp/data/probe";
    my $p = PVE::RedisManager::Health::fsync_probe($dir);
    ok($p->{ok}, 'fsync_probe: riuscito su directory temporanea');
    like($p->{latency_ms}, qr/^\d+(?:\.\d+)?$/,
         'fsync_probe: latenza numerica');

    # il file di prova non deve restare
    opendir(my $dh, $dir);
    my @left = grep { /^\.prm-fsync-probe-/ } readdir($dh);
    closedir($dh);
    is_deeply(\@left, [], 'fsync_probe: nessun file di prova residuo');

    # Percorso non creabile: il probe deve riportare l'errore, non morire.
    # (chmod 0555 non basta: i test girano come root, che scrive comunque.)
    my $p2 = PVE::RedisManager::Health::fsync_probe('/proc/impossibile/probe');
    ok(!$p2->{ok}, 'fsync_probe: percorso non creabile -> ok falso');
    ok(defined $p2->{error} && $p2->{error} ne '',
       'fsync_probe: errore riportato');
}

# ---------------------------------------------------------------------------
# Health: log_recovery_markers
# ---------------------------------------------------------------------------
{
    my $inst = { name => 'demo', log_dir => "$tmp/log" };
    is_deeply(PVE::RedisManager::Health::log_recovery_markers($inst), [],
              'log_recovery_markers: log assente -> lista vuota');

    open(my $fh, '>', "$tmp/log/demo.log") or die $!;
    print $fh "1:M 01 Jan 2026 00:00:00.000 * Ready to accept connections\n";
    print $fh "1:M 01 Jan 2026 00:00:01.000 # Failed opening the RDB file dump.rdb\n";
    print $fh "1:M 01 Jan 2026 00:00:02.000 * Background saving started by pid 42\n";
    close($fh);

    my $m = PVE::RedisManager::Health::log_recovery_markers($inst);
    is_deeply($m, ['Failed opening the RDB file'],
              'log_recovery_markers: solo il marker di errore reale');

    # log pulito: nessun marker
    open(my $f2, '>', "$tmp/log/pulito.log") or die $!;
    print $f2 "1:M * Background append only file rewriting started by pid 7\n";
    close($f2);
    is_deeply(
        PVE::RedisManager::Health::log_recovery_markers(
            { name => 'pulito', log_dir => "$tmp/log" }),
        [], 'log_recovery_markers: successo AOF non e\' un errore');
}

# ---------------------------------------------------------------------------
# Health: check su istanza non attiva (nessun accesso a Redis)
# ---------------------------------------------------------------------------
{
    # status() chiama systemctl su un'unita' inesistente: risulta non attiva
    my $store = bless { data => { instances => {
        demo => { name => 'demo', port => 1,
                  conf_path => "$tmp/etc/demo.conf",
                  data_dir => "$tmp/data/demo",
                  log_dir => "$tmp/log" },
    } } }, 'MemStore';

    my $h = PVE::RedisManager::Health::check($store, 'demo');
    is($h->{status}, 'unknown', 'check: istanza non attiva -> unknown');
    is(scalar(@{ $h->{alerts} }), 1, 'check: un solo allarme informativo');
    is($h->{alerts}[0]{code}, 'PRS-007', 'check: codice PRS-007');
    is($h->{alerts}[0]{level}, 'info', 'check: livello info');

    my $o = PVE::RedisManager::Health::overview($store);
    is(scalar(@$o), 1, 'overview: una istanza');
    is($o->[0]{status}, 'unknown', 'overview: status unknown');
}

# ---------------------------------------------------------------------------
# Health su Redis REALE (sola lettura)
# ---------------------------------------------------------------------------
SKIP: {
    my $real = '/root/pve-redis-manager';
    skip 'progetto reale assente', 3 if !-f "$real/var/store.json";

    local $ENV{PRM_HOME} = $real;
    require PVE::RedisManager::Store;
    my $store = PVE::RedisManager::Store::get_store();
    my @names = keys %{ $store->data->{instances} };
    skip 'nessuna istanza reale', 3 if !@names;

    my $name = $names[0];
    my $h = PVE::RedisManager::Health::check($store, $name);
    is(ref $h, 'HASH', "check reale ($name): restituisce un hash");
    ok(defined $h->{status}, 'check reale: status definito');
    is(ref $h->{alerts}, 'ARRAY', 'check reale: alerts e\' una lista');

    # Il filesystem della directory dati deve essere identificato.
    my $inst = $store->data->{instances}{$name};
    my $fs = PVE::RedisManager::Health::fs_of($inst->{data_dir});
    ok($fs, 'fs_of reale: filesystem identificato');
}

done_testing();
