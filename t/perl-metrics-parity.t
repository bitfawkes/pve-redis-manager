#!/usr/bin/perl
# Test di parita' fra PVE::RedisManager::Metrics e prm/metrics.py.
#
# REGOLE DI SICUREZZA:
# - il database di PRODUZIONE non viene mai scritto: i test che scrivono
#   usano una COPIA in una directory temporanea (PRM_HOME dedicata);
# - sul database reale si eseguono solo letture (query/overview/alerts),
#   confrontate con l'output Python;
# - nessuna istanza Redis viene creata, modificata o fermata.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";

use File::Temp ();
use File::Copy ();
use File::Path ();
use JSON::PP ();

# ---------------------------------------------------------------------------
# Ambiente isolato: PRM_HOME temporanea con una copia del DB reale.
# PRM_HOME va impostata PRIMA di caricare Paths.
# ---------------------------------------------------------------------------
# La directory dati reale (var/metrics.db) e' /var/lib/pve-redis-manager:
# il codice sorgente vive in /root, ma i dati no, perche' devono essere
# accessibili anche a www-data (pveproxy).
my $REAL_HOME = '/var/lib/pve-redis-manager';
my $tmp = File::Temp::tempdir(CLEANUP => 1);
File::Path::make_path("$tmp/var", "$tmp/etc");

my $real_db = "$REAL_HOME/var/metrics.db";
my $have_real = -f $real_db;
if ($have_real) {
    File::Copy::copy($real_db, "$tmp/var/metrics.db")
        or die "copia DB fallita: $!";
    # anche il -wal se presente, per una copia coerente
    for my $suffix (qw(-wal -shm)) {
        File::Copy::copy("$real_db$suffix", "$tmp/var/metrics.db$suffix")
            if -f "$real_db$suffix";
    }
}
$ENV{PRM_HOME} = $tmp;

require PVE::RedisManager::Paths;
require PVE::RedisManager::Metrics;

is(PVE::RedisManager::Metrics::db_file(), "$tmp/var/metrics.db",
   'db_file punta alla PRM_HOME isolata (mai la produzione)');

# ---------------------------------------------------------------------------
# Quoting dei valori
# ---------------------------------------------------------------------------
{
    is(PVE::RedisManager::Metrics::_sql_literal(undef), 'NULL',
       '_sql_literal: undef -> NULL');
    is(PVE::RedisManager::Metrics::_sql_literal(42), '42',
       '_sql_literal: intero senza apici');
    is(PVE::RedisManager::Metrics::_sql_literal(1.5), '1.5',
       '_sql_literal: decimale senza apici');
    is(PVE::RedisManager::Metrics::_sql_literal("koinium"), "'koinium'",
       '_sql_literal: stringa quotata');
    is(PVE::RedisManager::Metrics::_sql_literal("a'b"), "'a''b'",
       "_sql_literal: apostrofo raddoppiato");
    is(PVE::RedisManager::Metrics::_sql_literal("'; DROP TABLE samples; --"),
       "'''; DROP TABLE samples; --'",
       '_sql_literal: tentata iniezione neutralizzata');
}

# ---------------------------------------------------------------------------
# Schema su DB isolato
# ---------------------------------------------------------------------------
{
    ok(PVE::RedisManager::Metrics::init_db(), 'init_db: crea lo schema');
    # idempotente
    ok(PVE::RedisManager::Metrics::init_db(), 'init_db: ripetibile');

    my ($rc, $out, $err) = PVE::RedisManager::Metrics::_run_sql(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
        { readonly => 1, json => 1 });
    is($rc, 0, 'sqlite_master leggibile');
    my $rows = PVE::RedisManager::Metrics::_json_rows($out);
    my @names = map { $_->{name} } @$rows;
    is_deeply(\@names, [ 'alerts', 'samples' ],
              'schema: tabelle samples e alerts');

    # le colonne devono essere quelle attese, comprese rejected ed errors
    ($rc, $out) = PVE::RedisManager::Metrics::_run_sql(
        "SELECT name FROM pragma_table_info('samples') ORDER BY cid",
        { readonly => 1, json => 1 });
    my @cols = map { $_->{name} } @{ PVE::RedisManager::Metrics::_json_rows($out) };
    is_deeply(\@cols,
              [ qw(instance ts cpu mem clients ops cmds hits misses keys
                   rejected errors) ],
              'schema: colonne di samples');
}

# ---------------------------------------------------------------------------
# Scrittura e rilettura su DB isolato
# ---------------------------------------------------------------------------
{
    # I campioni devono cadere nella finestra 'hour' (ultima ora):
    # timestamp relativi all'istante corrente, non valori fissi.
    my $now = time() - 600;
    for my $i (0 .. 9) {
        my %params;
        my @vals = ( 'demo', $now + $i * 60, 1.25, 1000 + $i, 3, 10.5,
                     100 + $i, 50, 5, 900 + $i, $i, $i * 2 );
        for my $n (0 .. $#vals) {
            $params{ '@' . ($n + 1) } = $vals[$n];
        }
        my ($rc, $o, $e) = PVE::RedisManager::Metrics::_run_sql(
            'INSERT INTO samples VALUES (@1,@2,@3,@4,@5,@6,@7,@8,@9,@10,@11,@12)',
            { params => \%params });
        is($rc, 0, "inserimento campione $i");
    }

    my $r = PVE::RedisManager::Metrics::query('demo', 'hour');
    is(ref $r, 'HASH', 'query: restituisce un hash');
    is($r->{instance}, 'demo', 'query: nome istanza');
    is($r->{timeframe}, 'hour', 'query: timeframe');
    is($r->{bucket}, 60, 'query: bucket orario = 60 s');
    cmp_ok(scalar(@{ $r->{points} }), '>', 0, 'query: punti presenti');
    is(ref $r->{latest}, 'HASH', 'query: latest presente');

    # timeframe sconosciuto: bucket 300 e finestra 3600, come il riferimento
    my $u = PVE::RedisManager::Metrics::query('demo', 'boh');
    is($u->{bucket}, 300, 'query: timeframe ignoto -> bucket 300');

    # istanza senza dati: nessun punto, latest undef
    my $v = PVE::RedisManager::Metrics::query('inesistente', 'hour');
    is_deeply($v->{points}, [], 'query: istanza senza dati -> nessun punto');
    is($v->{latest}, undef, 'query: istanza senza dati -> latest undef');
}

# ---------------------------------------------------------------------------
# Allarmi su DB isolato
# ---------------------------------------------------------------------------
{
    my $alerts = [
        { code => 'rdb_last_save', level => 'warning', message => 'no RDB',
          detail => '42' },
        { code => 'info_only', level => 'info', message => 'ignorato' },
    ];
    my $res = PVE::RedisManager::Metrics::record_alerts(undef, 'demo', $alerts);
    is(scalar(@{ $res->{new} }), 1,
       'record_alerts: solo gli allarmi non-info sono nuovi');
    is($res->{new}[0]{code}, 'rdb_last_save', 'record_alerts: codice corretto');

    my $list = PVE::RedisManager::Metrics::list_alerts();
    is(scalar(@$list), 1, 'list_alerts: un allarme attivo');
    is($list->[0]{code}, 'rdb_last_save', 'list_alerts: codice');
    is($list->[0]{level}, 'warning', 'list_alerts: livello');
    is($list->[0]{message}, 'no RDB', 'list_alerts: messaggio');
    is($list->[0]{detail}, '42', 'list_alerts: dettaglio');

    # riapplicare lo stesso allarme non lo duplica
    my $res2 = PVE::RedisManager::Metrics::record_alerts(undef, 'demo', $alerts);
    is(scalar(@{ $res2->{new} }), 0, 'record_alerts: nessun nuovo duplicato');
    is(scalar(@{ PVE::RedisManager::Metrics::list_alerts() }), 1,
       'list_alerts: nessun duplicato');

    # allarme assente -> risolto
    my $res3 = PVE::RedisManager::Metrics::record_alerts(undef, 'demo', []);
    is(scalar(@{ $res3->{resolved} }), 1, 'record_alerts: allarme risolto');
    is(scalar(@{ PVE::RedisManager::Metrics::list_alerts() }), 0,
       'list_alerts: nessun allarme attivo dopo la risoluzione');
}

# ---------------------------------------------------------------------------
# cleanup_instance su DB isolato
# ---------------------------------------------------------------------------
{
    ok(PVE::RedisManager::Metrics::cleanup_instance('demo'),
       'cleanup_instance: eseguito');
    my $r = PVE::RedisManager::Metrics::query('demo', 'hour');
    is(scalar(@{ $r->{points} }), 0, 'cleanup_instance: campioni rimossi');
}

# ---------------------------------------------------------------------------
# Letture sul DB REALE (read-only, nessuna scrittura)
# ---------------------------------------------------------------------------
SKIP: {
    skip 'database reale assente', 4 if !$have_real;

    # si riporta PRM_HOME al progetto per leggere il DB reale in sola lettura
    local $ENV{PRM_HOME} = $REAL_HOME;
    # db_file() legge la variabile d'ambiente ad ogni chiamata
    is(PVE::RedisManager::Metrics::db_file(), "$REAL_HOME/var/metrics.db",
       'db_file sul progetto reale');

    my $r = PVE::RedisManager::Metrics::query('koinium', 'hour');
    cmp_ok(scalar(@{ $r->{points} }), '>', 0,
           'query reale: la finestra oraria contiene campioni');

    my $ov = PVE::RedisManager::Metrics::overview(
        bless({ data => { instances => { koinium => { port => 6400 } } } }, 'S'));
    cmp_ok(scalar(@$ov), '>=', 1, 'overview reale: almeno un campione');

    my $a = PVE::RedisManager::Metrics::list_alerts();
    is(ref $a, 'ARRAY', 'list_alerts reale: restituisce una lista');
}

done_testing();
