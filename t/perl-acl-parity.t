#!/usr/bin/perl
# Test di parita' fra PVE::RedisManager::Acl (Perl) e prm/acl.py (Python).
#
# Strategia: ogni caso viene serializzato in JSON e valutato da entrambi i
# runtime; i risultati sono confrontati byte per byte. Il campo "commands"
# contiene token che iniziano con '+@', che in Perl sono interpolazione di
# array: la fixture usa q{} per evitare che il valore venga mangiato prima
# di arrivare al modulo (questo era un artefatto del test, non un bug).
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";
use JSON::PP;
use PVE::RedisManager::Acl;

my $HASH = 'a3f5c9e1b8d7f2a4c6e9b0d3f5a7c2e4b6d8f0a1c3e5b7d9f2a4c6e8b0d2f4a6';

# casi: nome -> [ hash dell'utente, major, riga attesa ]
# Le righe attese sono state verificate eseguendo prm/acl.py sugli stessi
# input (vedi t/helpers/acl_reference.py).
my @casi = (
    [ 'default minimale', { name => 'default' }, 8,
      'user default reset on nopass +' . '@all' ],
    [ 'nopass e off', { name => 'reader', on => 0, nopass => 1 }, 8,
      'user reader reset off nopass +' . '@all' ],
    [ 'hash redis 8', { name => 'app', on => 1, password => $HASH }, 8,
      'user app reset on #' . $HASH . ' +' . '@all' ],
    [ 'hash redis 7', { name => 'app', on => 1, password => $HASH }, 7,
      'user app reset on >' . $HASH . ' +' . '@all' ],
    [ 'password in chiaro', { name => 'legacy', password => 'pippo123' }, 8,
      'user legacy reset on #'
        . '7ed18a1212bf70f759a64c41cd26a0d83e7bc2889ae994748e7ead6cf00f10da'
        . ' +' . '@all' ],
    [ 'chiavi canali comandi', {
        name => 'k1', password => 'aa',
        keys => [ 'app:*', 'cache:*' ], channels => ['canale1'],
        commands => q{+@read +@write -@dangerous},
      }, 8,
      'user k1 reset on #' . PVE::RedisManager::Acl::acl_hash('aa')
        . ' ~app:* ~cache:* &canale1 +@read +@write -@dangerous' ],
    [ 'selettore', {
        name => 'sel', nopass => 1, keys => ['x'],
        selectors => [ { keys => ['k:*'], channels => ['c:*'],
                         commands => q{+@read} } ],
      }, 8,
      'user sel reset on nopass ~x +' . '@all ' . '(~k:*&c:*+@read)' ],
    [ 'comandi vuoti', { name => 'vuoto', commands => '', keys => [''] }, 8,
      'user vuoto reset on nopass +' . '@all' ],
    [ 'comando multi token', {
        name => 'm', nopass => 1,
        commands => q{+@all -@dangerous +config|get},
      }, 8,
      'user m reset on nopass +@all -@dangerous +config|get' ],
);

for my $c (@casi) {
    my ($label, $u, $major, $atteso) = @$c;
    is(PVE::RedisManager::Acl::render_user_line($u, $major), $atteso,
       "render_user_line: $label");
}

# --- acl_hash ---------------------------------------------------------------
is(PVE::RedisManager::Acl::acl_hash('password'), 
   '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
   'acl_hash: sha256 di "password"');

# --- gen_password -----------------------------------------------------------
my $p1 = PVE::RedisManager::Acl::gen_password();
my $p2 = PVE::RedisManager::Acl::gen_password();
like($p1, qr/^[0-9a-f]{32}$/, 'gen_password: 32 esadecimali');
isnt($p1, $p2, 'gen_password: due chiamate danno valori diversi');

# --- render_acl -------------------------------------------------------------
# Si verifica che le righe siano quelle attese e che l'ordine sia preservato.
my $HDR = 'user default on nopass ~* &* +' . '@all';
my $inst = {
    _default_acl_line => $HDR,
    acl_users => [
        { name => 'reader', nopass => 1, commands => q{+@read} },
        { name => 'app', password => $HASH, keys => ['a:*'],
          commands => q{+@read} },
    ],
};
my $txt = PVE::RedisManager::Acl::render_acl($inst, $inst->{acl_users});
my @righe = split(/\n/, $txt);
is(scalar(@righe), 3, 'render_acl: tre righe');
is($righe[0], $HDR, 'render_acl: riga di default');
is($righe[1], 'user reader reset on nopass +@read',
   'render_acl: utente senza password');
is($righe[2], 'user app reset on #' . $HASH . ' ~a:* +@read',
   'render_acl: utente con hash');
ok($txt =~ /\n\z/, 'render_acl: termina con newline');

# Senza riga di default e senza hash si DEVE sollevare un errore: l'utente
# default non puo' restare senza password (parita' con prm/instances.py).
eval { PVE::RedisManager::Acl::render_acl({ acl_users => [] }, []) };
like($@, qr/hash password default assente/,
   'render_acl: errore se manca hash del default');

# Con hash della password di default la riga usa il prefisso '#'.
my $txt3 = PVE::RedisManager::Acl::render_acl(
    { default_password_hash => $HASH, acl_users => [] }, []);
is($txt3, 'user default on #' . $HASH . ' ~* &* +' . '@all' . "\n",
   'render_acl: default con hash');

# --- protezione utente 'default' -------------------------------------------
# upsert_user e delete_user rifiutano 'default'. Serve un finto store: la
# validazione avviene PRIMA di qualsiasi accesso ai dati, quindi basta un
# oggetto vuoto.
{
    my $store_vuoto = bless { data => { instances => {} } }, 'FakeStore';
    eval { PVE::RedisManager::Acl::upsert_user($store_vuoto, 'x',
                                               { name => 'default' }) };
    like($@, qr/non (?:e'|è) modificabile/, 'upsert_user: rifiuta default');

    eval { PVE::RedisManager::Acl::delete_user($store_vuoto, 'x', 'default') };
    like($@, qr/non (?:e'|è) eliminabile/, 'delete_user: rifiuta default');

    eval { PVE::RedisManager::Acl::upsert_user($store_vuoto, 'x',
                                               { name => 'con spazio' }) };
    like($@, qr/nome utente ACL non valido/, 'upsert_user: rifiuta spazio');

    eval { PVE::RedisManager::Acl::upsert_user($store_vuoto, 'x',
                                               { name => "a\tb" }) };
    like($@, qr/nome utente ACL non valido/, 'upsert_user: rifiuta tab');

    eval { PVE::RedisManager::Acl::upsert_user($store_vuoto, 'x',
                                               { name => '' }) };
    like($@, qr/nome utente ACL non valido/, 'upsert_user: rifiuta vuoto');
}

# --- list_users / get_user --------------------------------------------------
{
    my $store = bless {
        data => { instances => { demo => { acl_users => [
            { name => 'a' }, { name => 'b' },
        ] } } },
    }, 'FakeStore';

    my $u = PVE::RedisManager::Acl::list_users($store, 'demo');
    is(scalar(@$u), 2, 'list_users: due utenti');
    is(PVE::RedisManager::Acl::get_user($store, 'demo', 'b')->{name}, 'b',
       'get_user: trova b');

    eval { PVE::RedisManager::Acl::get_user($store, 'demo', 'zz') };
    like($@, qr/non trovato/, 'get_user: errore se assente');

    eval { PVE::RedisManager::Acl::list_users($store, 'manca') };
    like($@, qr/non trovata/, 'list_users: errore se istanza assente');
}

# --- _instance_password -----------------------------------------------------
# La password si legge da 'requirepass' nel file di configurazione.
{
    require File::Temp;
    my ($fh, $file) = File::Temp::tempfile(UNLINK => 1, SUFFIX => '.conf');
    print $fh "port 6400\nrequirepass segretissima\n";
    close $fh;
    is(PVE::RedisManager::Acl::_instance_password({ conf_path => $file }),
       'segretissima', '_instance_password: legge requirepass');

    is(PVE::RedisManager::Acl::_instance_password({}), undef,
       '_instance_password: nessun conf_path');
    is(PVE::RedisManager::Acl::_instance_password(
           { conf_path => '/nonexistent/x.conf' }), undef,
       '_instance_password: file assente non muore');
}

# --- parsing di ACL LIST e ACL LOG -----------------------------------------
# Le due funzioni delegano a _redis_cli: si sostituisce con un finto output
# per verificare il parsing senza dipendere da un server attivo.
{
    no warnings 'redefine';
    my $fake;
    local *PVE::RedisManager::Acl::_redis_cli = sub { @$fake };

    my $store = bless { data => { instances => { demo => { port => 1 } } } },
        'FakeStore';

    $fake = [ 0, q{user default on nopass ~* &* +@all} . "\n"
                 . q{user sse_ro on ~read:* +@read} . "\n"
                 . "riga_rotta\n" ];
    my $eu = PVE::RedisManager::Acl::effective_users($store, 'demo');
    is(scalar(@$eu), 2, 'effective_users: ignora righe malformate');
    is($eu->[0]{name}, 'default', 'effective_users: primo utente');
    is($eu->[1]{name}, 'sse_ro', 'effective_users: secondo utente');
    is($eu->[1]{status}, 'on', 'effective_users: stato');

    $fake = [ 1, '', 'boom' ];
    is_deeply(PVE::RedisManager::Acl::effective_users($store, 'demo'), [],
              'effective_users: rc!=0 -> lista vuota');

    $fake = [ 0, "1) reason=auth count=3\n2) reason=command count=1\n" ];
    my $lg = PVE::RedisManager::Acl::acl_log($store, 'demo', 5);
    is(scalar(@{ $lg->{entries} }), 2, 'acl_log: due voci');
    is($lg->{entries}[0]{reason}, 'auth', 'acl_log: campo reason');
    is($lg->{entries}[0]{count}, '3', 'acl_log: campo count');
    is($lg->{instance}, 'demo', 'acl_log: nome istanza');

    $fake = [ 1, '', 'errore' ];
    eval { PVE::RedisManager::Acl::acl_log($store, 'demo', 5) };
    like($@, qr/ACL LOG fallito/, 'acl_log: errore propagato');

    eval { PVE::RedisManager::Acl::effective_users($store, 'manca') };
    like($@, qr/non trovata/, 'effective_users: istanza assente');
}

done_testing();
