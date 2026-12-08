#!/usr/bin/perl
# PVE::API2::Redis — verifiche strutturali della API nativa PVE.
#
# Copre:
#   - conteggio e forma delle route (metodo, path, nome, permesso);
#   - Decisione A: assenza totale delle route di autenticazione locale;
#   - corrispondenza con i gruppi funzionali di prm/api.py;
#   - permessi: GET => Sys.Audit, mutazioni => Sys.Modify,
#     POST di sola lettura (validate/diff/apply-preview/check) => Sys.Audit;
#   - nessun nome duplicato, nessun path duplicato per metodo;
#   - schema dei parametri valido e dichiarato.
#
# Il modulo viene caricato dal repository (payload/perl), non dal sistema:
# il codice installato in /usr/share/perl5 e' ancora il vecchio proxy.
use strict;
use warnings;
use Test::More;

use lib 'src';

require './t/helper-api2.pl';

my $tmp = ApiHelper::load_api();
my @routes = ApiHelper::routes();

# ------------------------------------------------------------------ conteggio
{
    # 90 route reali nel backend Python (86 decoratori, di cui uno dentro un
    # loop su 5 azioni). Rimosse 5 route di autenticazione locale per la
    # Decisione A (login, pve-sso, users POST, users DELETE, users PUT pwd).
    is(scalar @routes, 85, 'route registrate: 85 (90 Python - 5 auth locale)');

    my %bym;
    $bym{ $_->{method} }++ for @routes;
    my $tot = 0;
    $tot += $_ for values %bym;
    is($tot, 85, 'somma per metodo coerente');
    ok($bym{GET} && $bym{POST} && $bym{PUT} && $bym{DELETE},
        'presenti tutti i metodi GET/POST/PUT/DELETE');
}

# ------------------------------------------------------- Decisione A: no auth
{
    my @forbidden = (
        [ 'POST',   'auth/login' ],
        [ 'POST',   'auth/pve-sso' ],
        [ 'POST',   'auth/users' ],
        [ 'DELETE', 'auth/users/{username}' ],
        [ 'PUT',    'auth/users/{username}/password' ],
    );
    for my $f (@forbidden) {
        my ($m, $p) = @$f;
        my @hit = grep { $_->{method} eq $m && $_->{path} eq $p } @routes;
        is(scalar @hit, 0, "Decisione A: nessuna route $m /$p");
    }

    # Le sole route auth ammesse: eco del principal e utenti PVE.
    my @auth = grep { $_->{path} =~ m{^auth/} } @routes;
    is(scalar @auth, 2, 'restano solo 2 route auth (check + users PVE)');
    is_deeply([ sort map { "$_->{method} /$_->{path}" } @auth ],
        [ 'GET /auth/check', 'GET /auth/users' ],
        'route auth ammesse e invarianti');

    # /auth/users legge gli utenti PVE (non uno store locale): deve essere GET
    # con permesso Sys.Audit e nessun metodo di scrittura.
    ok(!(grep { $_->{path} eq 'auth/users' && $_->{method} ne 'GET' } @routes),
        "auth/users non ha metodi di scrittura (PVE gestisce gli utenti)");
}

# -------------------------------------------------------- gruppi funzionali
{
    my %group = (
        instances  => 0, profiles => 0, workloads => 0, changes => 0,
        history    => 0, backup   => 0, metrics   => 0, settings => 0,
    );
    for my $r (@routes) {
        $group{instances}++ if $r->{path} =~ m{^instances};
        $group{profiles}++  if $r->{path} =~ m{^profiles};
        $group{workloads}++ if $r->{path} =~ m{^workloads};
        $group{changes}++   if $r->{path} =~ m{^changes};
        $group{history}++   if $r->{path} =~ m{^history};
        $group{backup}++    if $r->{path} =~ m{backups};
        $group{metrics}++   if $r->{path} =~ m{^metrics};
        $group{settings}++  if $r->{path} =~ m{^settings};
    }
    ok($group{instances} >= 30, "gruppo istanze presente ($group{instances})");
    ok($group{profiles}  >= 8,  "gruppo profili presente ($group{profiles})");
    ok($group{workloads} >= 10, "gruppo workload presente ($group{workloads})");
    ok($group{changes}   >= 5,  "gruppo modifiche presente ($group{changes})");
    ok($group{history}   >= 3,  "gruppo history presente ($group{history})");
    ok($group{backup}    >= 7,  "gruppo backup presente ($group{backup})");
    ok($group{metrics}   >= 2,  "gruppo metriche presente ($group{metrics})");
    ok($group{settings}  >= 2,  "gruppo impostazioni presente ($group{settings})");
}

# ------------------------------------------------------------------ permessi
{
    # POST di sola lettura: non modificano stato -> Sys.Audit
    my %readonly_post = map { $_ => 1 } (
        'instances/{name}/config/validate',
        'instances/{name}/config/diff',
        'profiles/{pid}/apply-preview',
        'workloads/{vmid}/check',
    );

    my @bad;
    for my $r (@routes) {
        my $priv = $r->{priv} // '';
        my $want;
        if ($r->{method} eq 'GET') {
            $want = 'Sys.Audit';
        }
        elsif ($r->{method} eq 'POST' && $readonly_post{ $r->{path} }) {
            $want = 'Sys.Audit';
        }
        else {
            $want = 'Sys.Modify';
        }
        push @bad, "$r->{method} /$r->{path} ($priv != $want)"
            if $priv ne $want;
    }
    is(scalar @bad, 0, 'permessi coerenti per metodo')
        or diag(join("\n", @bad));

    # nessuna route senza permesso dichiarato
    my @nopriv = grep { !defined $_->{priv} } @routes;
    is(scalar @nopriv, 0, 'ogni route dichiara un permesso');
}

# ------------------------------------------------------------ unicità/schema
{
    my %name;
    my @dup;
    for my $r (@routes) {
        push @dup, $r->{name} if $name{ $r->{name} }++;
    }
    is(scalar @dup, 0, 'nessun nome di metodo duplicato')
        or diag("duplicati: @dup");

    my %pm;
    my @dup2;
    for my $r (@routes) {
        my $k = "$r->{method} $r->{path}";
        push @dup2, $k if $pm{$k}++;
    }
    is(scalar @dup2, 0, 'nessun path duplicato per metodo')
        or diag("duplicati: @dup2");

    # nessun path assoluto o con slash iniziale/finale
    my @badpath = grep { $_->{path} =~ m{^/} || $_->{path} =~ m{/$} } @routes;
    is(scalar @badpath, 0, 'i path sono relativi e senza slash finale');

    # ogni route ha description e returns
    my @nodesc = grep { !defined $_->{info}{description} || $_->{info}{description} eq '' }
        @routes;
    is(scalar @nodesc, 0, 'ogni route ha una descrizione');
    my @noret = grep { ref $_->{info}{returns} ne 'HASH' } @routes;
    is(scalar @noret, 0, 'ogni route dichiara returns');
}

# ------------------------------------------- route specifiche obbligatorie
{
    my %need = (
        'GET instances'                          => 1,
        'POST instances'                         => 1,
        'DELETE instances/{name}'                => 1,
        'POST instances/{name}/start'            => 1,
        'POST instances/{name}/stop'             => 1,
        'POST instances/{name}/restart'          => 1,
        'GET instances/{name}/config'            => 1,
        'PUT instances/{name}/config'            => 1,
        'POST instances/{name}/config/validate'  => 1,
        'POST instances/{name}/config/diff'      => 1,
        'PUT instances/{name}/acl/users/{username}' => 1,
        'POST instances/{name}/backups'          => 1,
        'POST instances/{name}/backups/{bid}/restore' => 1,
        'POST changes/{cid}/apply'               => 1,
        'POST changes/{cid}/rollback'            => 1,
        'GET instances/{name}/backup-policy'     => 1,
        'PUT instances/{name}/backup-policy'     => 1,
        'GET firewall/status'                    => 1,
        'GET workloads'                          => 1,
        'GET updates/redis'                      => 1,
        'GET settings'                           => 1,
        'PUT settings'                           => 1,
    );
    my %have = map { ("$_->{method} $_->{path}" => 1) } @routes;
    for my $k (sort keys %need) {
        ok($have{$k}, "route presente: $k");
    }
}

# --------------------------------- struttura del routing (vincolo PVE)
{
    # PVE::RESTHandler non ammette un segmento fisso e uno a regex allo
    # stesso livello: quelle raccolte sono state spostate su un prefisso
    # proprio. Verifichiamo che ogni percorso "spostato" esista davvero,
    # cosi' nessuna funzione e' andata persa nella traduzione.
    my %moved = (
        'profiles-compare'              => 'profiles/compare',
        'profiles-import'               => 'profiles/import',
        'workloads-network-policy'      => 'workloads/network-policy',
        'workloads-network-policy/apply' => 'workloads/network-policy/apply',
        'workloads-permissions'         => 'workloads/permissions',
        'workloads-regenerate'          => 'workloads/regenerate',
        'metrics-overview'              => 'metrics/overview',
    );
    my %paths = map { $_->{path} => 1 } @routes;
    for my $now (sort keys %moved) {
        ok($paths{$now}, "percorso presente: /$now (era /$moved{$now})");
    }

    # capabilities espone la versione come parametro: il path fisso esiste
    # e dichiara il parametro version.
    my ($caps) = grep { $_->{path} eq 'capabilities' && $_->{method} eq 'GET' }
        @routes;
    ok($caps, 'capabilities presente');
    ok($caps && $caps->{info}{parameters}{properties}{version},
        'capabilities accetta il parametro version (sostituisce /{version})');
}

done_testing();
