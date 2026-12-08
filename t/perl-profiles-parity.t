#!/usr/bin/perl
# Test di parita' fra PVE::RedisManager::Profiles e prm/profiles.py.
#
# REGOLE DI SICUREZZA:
# - nessuna istanza Redis viene creata, modificata o fermata;
# - i test CRUD usano uno store in memoria, mai il datastore reale;
# - i test sui profili reali sono in sola lettura;
# - PRM_HOME punta a una directory temporanea.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";

use File::Temp ();
use File::Path ();
use JSON::PP ();

my $tmp = File::Temp::tempdir(CLEANUP => 1);
File::Path::make_path("$tmp/var", "$tmp/etc");
$ENV{PRM_HOME} = $tmp;

require PVE::RedisManager::Profiles;
require PVE::RedisManager::Paths;

sub mem_store {
    my $st = bless { data => { profiles => {}, instances => {} },
                     events => [], saves => 0 }, 'MemStore';
    no strict 'refs';
    *{'MemStore::save'} = sub { $_[0]{saves}++ };
    *{'MemStore::log_event'} = sub {
        my ($s, $lvl, $msg) = @_;
        push @{ $s->{events} }, [ $lvl, $msg ];
    };
    return $st;
}

# ---------------------------------------------------------------------------
# slug
# ---------------------------------------------------------------------------
{
    my %casi = (
        'Cache'            => 'cache',
        'high-throughput'  => 'high-throughput',
        'High Durability'  => 'high-durability',
        '  spazi  '        => 'spazi',
        '!!!'              => 'profilo',
        # lettere accentate: str.isalnum() le considera alfanumeriche
        "\x{e0}\x{e8}\x{ec}" => "\x{e0}\x{e8}\x{ec}",
        'profilo 1'        => 'profilo-1',
        'A_B.C'            => 'a-b-c',
        ''                 => 'profilo',
    );
    for my $k (sort keys %casi) {
        is(PVE::RedisManager::Profiles::slug($k), $casi{$k},
           'slug(' . _vis($k) . ')');
    }
}

sub _vis {
    my $s = $_[0];
    $s =~ s/([^\x20-\x7e])/sprintf('\\x{%x}', ord $1)/ge;
    return "'$s'";
}

# ---------------------------------------------------------------------------
# Dati built-in: stessi valori del riferimento Python
# ---------------------------------------------------------------------------
{
    my $cats = PVE::RedisManager::Profiles::profile_categories();
    is_deeply($cats,
              [ qw(cache standard general high-throughput high-durability
                   streams backend accounting mining trading custom) ],
              'categorie: elenco e ordine');

    my $b = PVE::RedisManager::Profiles::builtin_profiles();
    is_deeply([ sort keys %$b ],
              [ qw(accounting backend cache general high-durability
                   high-throughput mining standard streams trading) ],
              'builtin: 10 profili attesi');

    # valori campione verificati contro prm/profiles.py
    is($b->{cache}{name}, 'Cache', 'builtin cache: nome');
    is($b->{cache}{category}, 'cache', 'builtin cache: categoria');
    is($b->{cache}{directives}{maxmemory}, '1gb', 'builtin cache: maxmemory');
    is($b->{cache}{directives}{'maxmemory-policy'}, 'allkeys-lru',
       'builtin cache: maxmemory-policy');
    is($b->{cache}{directives}{save}, '', 'builtin cache: save vuoto');
    is($b->{standard}{directives}{appendonly}, 'yes',
       'builtin standard: appendonly');
    is($b->{general}{directives}{save}, '900 1 300 10',
       'builtin general: save');
    is($b->{trading}{name}, 'Trading', 'builtin trading: nome');

    # L'ORDINE delle direttive e' quello del Python, non alfabetico.
    my @order = @{ $b->{cache}{_order} };
    is($order[0], 'maxmemory', 'builtin cache: primo direttiva in ordine');
    is($order[1], 'maxmemory-policy', 'builtin cache: seconda direttiva');
    is($order[3], 'appendonly', 'builtin cache: quarta direttiva');
}

# ---------------------------------------------------------------------------
# Seed e CRUD su store in memoria
# ---------------------------------------------------------------------------
{
    my $st = mem_store();
    ok(PVE::RedisManager::Profiles::seed_builtins($st),
       'seed: inserisce i built-in la prima volta');
    is(scalar(keys %{ $st->{data}{profiles} }), 10, 'seed: 10 profili');
    ok(!PVE::RedisManager::Profiles::seed_builtins($st),
       'seed: non reinserisce se gia presenti');

    my $l = PVE::RedisManager::Profiles::list_profiles($st);
    is_deeply([ sort keys %$l ], [ sort keys %{ $st->{data}{profiles} } ],
              'list_profiles: tutte le chiavi');

    my $p = PVE::RedisManager::Profiles::get_profile($st, 'cache');
    is($p->{id}, 'cache', 'get_profile: id');
    eval { PVE::RedisManager::Profiles::get_profile($st, 'nope') };
    like($@, qr/profilo 'nope' non trovato/, 'get_profile: errore se assente');

    # create
    my $new = PVE::RedisManager::Profiles::create_profile($st, {
        name => 'Mio Profilo', category => 'custom',
        directives => [ [ 'maxmemory', '256mb' ], [ 'appendonly', 'no' ] ],
    });
    is($new->{id}, 'mio-profilo', 'create_profile: id da slug');
    is($new->{builtin}, 0, 'create_profile: non builtin');
    is($new->{directives}{maxmemory}, '256mb', 'create_profile: direttiva');
    eval { PVE::RedisManager::Profiles::create_profile($st,
        { name => 'Mio Profilo' }) };
    like($@, qr/gia' esistente/, 'create_profile: rifiuta duplicati');

    # update con merge
    my $u = PVE::RedisManager::Profiles::update_profile($st, 'mio-profilo',
        { description => 'aggiornato', directives => { maxmemory => '512mb' } });
    is($u->{description}, 'aggiornato', 'update_profile: descrizione');
    is($u->{directives}{maxmemory}, '512mb', 'update_profile: merge valore');
    is($u->{directives}{appendonly}, 'no',
       'update_profile: direttive non toccate restano');

    my $r = PVE::RedisManager::Profiles::update_profile($st, 'mio-profilo',
        { remove_directives => ['appendonly'] });
    ok(!exists $r->{directives}{appendonly},
       'update_profile: remove_directives');

    eval { PVE::RedisManager::Profiles::update_profile($st, 'nope', {}) };
    like($@, qr/non trovato/, 'update_profile: errore se assente');

    # duplicate
    my $d = PVE::RedisManager::Profiles::duplicate_profile($st, 'cache');
    is($d->{id}, 'cache--copia', 'duplicate_profile: id con suffisso');
    is($d->{builtin}, 0, 'duplicate_profile: la copia non e\' builtin');
    my $d2 = PVE::RedisManager::Profiles::duplicate_profile($st, 'cache');
    is($d2->{id}, 'cache--copia-2', 'duplicate_profile: secondo suffisso');
    # la copia non condivide strutture con l'originale
    $d->{directives}{maxmemory} = 'MODIFICATO';
    is(PVE::RedisManager::Profiles::get_profile($st, 'cache')->{directives}{maxmemory},
       '1gb', 'duplicate_profile: copia indipendente dall\'originale');

    # delete
    ok(PVE::RedisManager::Profiles::delete_profile($st, 'cache--copia-2'),
       'delete_profile: eseguito');
    eval { PVE::RedisManager::Profiles::delete_profile($st, 'cache--copia-2') };
    like($@, qr/non trovato/, 'delete_profile: errore se assente');
}

# ---------------------------------------------------------------------------
# Export / import / compare
# ---------------------------------------------------------------------------
{
    my $st = mem_store();
    PVE::RedisManager::Profiles::seed_builtins($st);

    my $json = PVE::RedisManager::Profiles::export_profile($st, 'cache');
    like($json, qr/"id"\s*:\s*"cache"/, 'export_profile: contiene id');
    like($json, qr/"directives"/, 'export_profile: contiene directives');

    # 'cache' esiste gia': un import con lo stesso id DEVE fallire.
    eval { PVE::RedisManager::Profiles::import_profile($st, $json) };
    like($@, qr/gia' esistente/, 'import_profile: rifiuta id gia esistente');

    # Con un id nuovo l'import riesce e conserva i dati.
    (my $json2 = $json) =~ s/"id"\s*:\s*"cache"/"id": "cache-importato"/;
    my $p = PVE::RedisManager::Profiles::import_profile($st, $json2);
    is($p->{id}, 'cache-importato', 'import_profile: id del nuovo profilo');
    is($p->{builtin}, 0, 'import_profile: importato non e builtin');

    eval { PVE::RedisManager::Profiles::import_profile($st, $json2) };
    like($@, qr/gia' esistente/, 'import_profile: rifiuta duplicati');

    eval { PVE::RedisManager::Profiles::import_profile($st, 'non json') };
    like($@, qr/non valido/, 'import_profile: rifiuta JSON invalido');

    eval { PVE::RedisManager::Profiles::import_profile($st, '{"a":1}') };
    like($@, qr/attesi id e directives/, 'import_profile: richiede id e directives');

    # compare
    my $c = PVE::RedisManager::Profiles::compare_profiles($st, 'cache', 'standard');
    is(ref $c->{added}, 'ARRAY', 'compare_profiles: added');
    is(ref $c->{removed}, 'ARRAY', 'compare_profiles: removed');
    is(ref $c->{changed}, 'ARRAY', 'compare_profiles: changed');
    is(ref $c->{unchanged}, 'ARRAY', 'compare_profiles: unchanged');
    my ($maxm) = grep { $_->{name} eq 'maxmemory' } @{ $c->{changed} };
    ok($maxm, 'compare_profiles: maxmemory risulta cambiato');
    is($maxm->{a}, '1gb', 'compare_profiles: valore in a');
    is($maxm->{b}, '512mb', 'compare_profiles: valore in b');
}

# ---------------------------------------------------------------------------
# apply_profile_to_text: valori attesi generati da prm/profiles.py
# ---------------------------------------------------------------------------
{
    my $prof = {
        directives => { maxmemory => '2gb', appendonly => 'yes',
                        save => '', newkey => 'v1' },
        _order => [ qw(maxmemory appendonly save newkey) ],
    };
    my $testo = "maxmemory 512mb\nport 6400\nappendonly no\n";

    my ($t, $c) = PVE::RedisManager::Profiles::apply_profile_to_text(
        $testo, $prof, 'conflict');
    is($t, "maxmemory 512mb\nport 6400\nappendonly no\nsave \"\"\nnewkey v1\n",
       'apply_profile_to_text conflict: testo');
    is_deeply($c,
              [ { name => 'maxmemory', current => '512mb', profile => '2gb' },
                { name => 'appendonly', current => 'no', profile => 'yes' } ],
              'apply_profile_to_text conflict: conflitti in ordine');

    ($t, $c) = PVE::RedisManager::Profiles::apply_profile_to_text(
        $testo, $prof, 'overwrite');
    is($t, "maxmemory 2gb\nport 6400\nappendonly yes\nsave \"\"\nnewkey v1\n",
       'apply_profile_to_text overwrite: il profilo vince');

    ($t, $c) = PVE::RedisManager::Profiles::apply_profile_to_text(
        $testo, $prof, 'skip');
    is($t, "maxmemory 512mb\nport 6400\nappendonly no\nsave \"\"\nnewkey v1\n",
       'apply_profile_to_text skip: vince la configurazione attuale');

    # valore vuoto esplicito: le nuove direttive restano, 'save' diventa ""
    ok(index($t, 'save ""') >= 0, 'apply: valore vuoto scritto come ""');

    # profilo vuoto: nessuna modifica
    my ($t2, $c2) = PVE::RedisManager::Profiles::apply_profile_to_text(
        $testo, { directives => {}, _order => [] }, 'conflict');
    is($t2, $testo, 'apply_profile_to_text: profilo vuoto non cambia il testo');
    is_deeply($c2, [], 'apply_profile_to_text: profilo vuoto senza conflitti');
}

# ---------------------------------------------------------------------------
# Invarianti di persistenza
# ---------------------------------------------------------------------------
{
    my @inv = PVE::RedisManager::Profiles::persistence_invariants();
    is_deeply(\@inv, [ [ 'appendonly', 'yes', 1 ], [ 'appendonly', 'no', 0 ] ],
              'persistence_invariants: come il riferimento');
}

# ---------------------------------------------------------------------------
# Conformita': istanza senza profilo
# ---------------------------------------------------------------------------
{
    my $st = mem_store();
    $st->{data}{instances}{demo} = { name => 'demo', conf_path => "$tmp/etc/x.conf" };
    PVE::RedisManager::Profiles::seed_builtins($st);

    my $r = PVE::RedisManager::Profiles::check_profile_conformance($st, 'demo');
    is($r->{status}, 'none', 'conformance: nessun profilo -> none');
    is($r->{profile}, undef, 'conformance: profile undef');
    is_deeply($r->{checks}, [], 'conformance: checks vuoti');
    is_deeply($r->{mismatches}, [], 'conformance: mismatches vuoti');
}

done_testing();
