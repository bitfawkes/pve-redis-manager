#!/usr/bin/perl
# MISSIONE 27 - Regressione: stato aggiornamenti Redis.
#
# PERCHE' QUESTO TEST
# -------------------
# La WebGUI del Redis Manager mostrava "Stato aggiornamenti sconosciuto" anche
# quando apt forniva informazioni complete e il pacchetto era aggiornato.
#
# Causa: PVE::RedisManager::Updates::redis_status() restituiva
# update_available => 0 oppure 1 (numeri). Il frontend esegue:
#
#     if (upd.update_available === true)        { ... }
#     else if (upd.update_available === false)  { ... }
#     else                                      { "sconosciuto" }
#
# In JavaScript `0 === false` e' FALSE (uguaglianza stretta fra tipi diversi),
# quindi nessuno dei due rami veniva preso e la UI cadeva sempre sull'else.
# Il difetto si manifestava sia con "aggiornato" sia con "aggiornamento
# disponibile": era il tipo del dato, non il valore.
#
# Il test verifica:
#   1. il tipo booleano JSON del valore (regressione vera e propria);
#   2. la coerenza fra update_available e il campo state;
#   3. tutti gli stati previsti: aggiornato, aggiornamento disponibile,
#      pacchetto non installato, repository non raggiungibili, versioni non
#      confrontabili;
#   4. che uno stato non determinabile non venga mai presentato come
#      "aggiornato" e che porti sempre una reason diagnostica.
#
# REGOLE DI SICUREZZA:
# - Nessuna istanza Redis viene creata, fermata o modificata.
# - Nessun pacchetto viene installato o rimosso.
# - La segnalazione dei guasti usa un override locale in memoria dei soli
#   helper di lettura (dpkg/apt), ripristinati al termine del blocco.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";
use JSON::PP ();

require PVE::RedisManager::Updates;

# --- 1. stato reale del nodo ------------------------------------------------
{
    PVE::RedisManager::Updates::reset_cache();
    my $st = PVE::RedisManager::Updates::redis_status(1);

    is(ref $st, 'HASH', 'redis_status: restituisce un hash');

    # REGRESSIONE: tipo booleano, non numerico
    is(ref($st->{update_available}), 'JSON::PP::Boolean',
       'M27: update_available e\' JSON::PP::Boolean (non un numero)');
    is(JSON::PP::is_bool($st->{update_available}), 1,
       'M27: is_bool(update_available) e\' vero');

    # Il valore serializzato deve essere true/false, mai 0/1
    my $enc = JSON::PP->new->allow_nonref;
    my $json = $enc->encode($st->{update_available});
    ok($json eq 'true' || $json eq 'false',
       "M27: serializzazione booleana ($json)");

    # state coerente
    my %validi = map { $_ => 1 } qw(
        update_available up_to_date not_installed unknown);
    ok($validi{ $st->{state} }, "M27: state valido ($st->{state})");

    if ($st->{state} eq 'up_to_date') {
        ok(!$st->{update_available},
           'M27: up_to_date -> update_available falso');
        is($json, 'false', 'M27: up_to_date -> JSON false');
    } elsif ($st->{state} eq 'update_available') {
        ok($st->{update_available},
           'M27: update_available -> update_available vero');
        is($json, 'true', 'M27: update_available -> JSON true');
    } else {
        ok(!defined $st->{update_available},
           'M27: stato non determinabile -> update_available undef');
    }
}

# --- 2. stato: pacchetto non installato ------------------------------------
{
    PVE::RedisManager::Updates::reset_cache();
    # simulo un pacchetto assente sostituendo il nome del pacchetto cercato
    my $orig_installed = \&PVE::RedisManager::Updates::installed_version;
    my $orig_candidate = \&PVE::RedisManager::Updates::candidate_version;
    no warnings 'redefine';
    local *PVE::RedisManager::Updates::installed_version = sub { undef };
    local *PVE::RedisManager::Updates::candidate_version = sub { undef };

    my $st = PVE::RedisManager::Updates::redis_status(1);
    is($st->{state}, 'not_installed',
       'M27: pacchetto assente -> state=not_installed');
    ok(!defined $st->{update_available},
       'M27: pacchetto assente -> update_available undef');
    ok(defined $st->{reason} && $st->{reason} ne '',
       'M27: pacchetto assente -> reason presente');
    ok($st->{reason} !~ /password|secret|token/i,
       'M27: reason non espone segreti');
}

# --- 3. stato: repository non raggiungibili --------------------------------
{
    PVE::RedisManager::Updates::reset_cache();
    no warnings 'redefine';
    local *PVE::RedisManager::Updates::installed_version = sub { '5:8.0.2' };
    # apt-cache policy non risponde -> candidate_version torna undef
    local *PVE::RedisManager::Updates::candidate_version = sub { undef };

    my $st = PVE::RedisManager::Updates::redis_status(1);
    is($st->{state}, 'unknown',
       'M27: candidata assente -> state=unknown');
    ok(!defined $st->{update_available},
       'M27: repo irraggiungibili -> update_available undef');
    like($st->{reason}, qr/candidata|repository/i,
         'M27: reason cita la causa (candidata/repository)');
    # MAI "aggiornato" quando non si puo' verificare
    isnt($st->{update_available}, JSON::PP::false,
         'M27: repo irraggiungibili NON viene presentato come aggiornato');
}

# --- 4. stato: candidata "(none)" ------------------------------------------
{
    PVE::RedisManager::Updates::reset_cache();
    no warnings 'redefine';
    local *PVE::RedisManager::Updates::installed_version = sub { '5:8.0.2' };
    local *PVE::RedisManager::Updates::candidate_version = sub { '(none)' };

    my $st = PVE::RedisManager::Updates::redis_status(1);
    is($st->{state}, 'unknown',
       'M27: candidata (none) -> state=unknown');
    ok(!defined $st->{update_available},
       'M27: candidata (none) -> update_available undef');
}

# --- 5. stato: aggiornamento disponibile -----------------------------------
{
    PVE::RedisManager::Updates::reset_cache();
    no warnings 'redefine';
    local *PVE::RedisManager::Updates::installed_version = sub { '5:8.0.2-1' };
    local *PVE::RedisManager::Updates::candidate_version = sub { '5:8.0.2-3' };

    my $st = PVE::RedisManager::Updates::redis_status(1);
    is($st->{state}, 'update_available',
       'M27: candidata piu\' nuova -> state=update_available');
    is(JSON::PP::is_bool($st->{update_available}), 1,
       'M27: update disponibile -> booleano');
    ok($st->{update_available}, 'M27: update disponibile -> vero');
    ok(!defined $st->{reason},
       'M27: update disponibile -> nessuna reason di errore');
}

# --- 6. stato: sistema aggiornato ------------------------------------------
{
    PVE::RedisManager::Updates::reset_cache();
    no warnings 'redefine';
    local *PVE::RedisManager::Updates::installed_version = sub { '5:8.0.2-3' };
    local *PVE::RedisManager::Updates::candidate_version = sub { '5:8.0.2-3' };

    my $st = PVE::RedisManager::Updates::redis_status(1);
    is($st->{state}, 'up_to_date',
       'M27: versioni uguali -> state=up_to_date');
    is(JSON::PP::is_bool($st->{update_available}), 1,
       'M27: aggiornato -> booleano');
    ok(!$st->{update_available}, 'M27: aggiornato -> falso');
}

# --- 7. versioni non confrontabili -----------------------------------------
{
    PVE::RedisManager::Updates::reset_cache();
    no warnings 'redefine';
    # dpkg --compare-versions esce con 2 su confronto non valido
    local *PVE::RedisManager::Updates::installed_version = sub { 'non-una-versione' };
    local *PVE::RedisManager::Updates::candidate_version = sub { '@@@' };

    my $st = PVE::RedisManager::Updates::redis_status(1);
    is($st->{state}, 'unknown',
       'M27: versioni non confrontabili -> state=unknown');
    ok(!defined $st->{update_available},
       'M27: versioni non confrontabili -> update_available undef');
    ok(defined $st->{reason} && $st->{reason} ne '',
       'M27: versioni non confrontabili -> reason presente');
}

# --- 8. cache: il tipo booleano sopravvive alla cache ----------------------
{
    PVE::RedisManager::Updates::reset_cache();
    my $a = PVE::RedisManager::Updates::redis_status(1);
    my $b = PVE::RedisManager::Updates::redis_status(0);
    is(ref($b->{update_available}), ref($a->{update_available}),
       'M27: il tipo di update_available e\' stabile nella cache');
    is($b->{state}, $a->{state}, 'M27: state stabile nella cache');
}

done_testing();
