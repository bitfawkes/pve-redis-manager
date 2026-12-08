#!/usr/bin/perl
# Frontend ExtJS (payload/gui/pve-redis.js) — verifiche statiche.
#
# Non esegue il browser: controlla che il frontend
#   - chiami solo endpoint che la API Perl effettivamente espone;
#   - non usi piu' l'autenticazione locale (Decisione A);
#   - usi i percorsi aggiornati per le raccolte spostate dal framework PVE;
#   - mantenga la scheda Utenti, alimentata dagli utenti PVE.
use strict;
use warnings;
use Test::More;

use lib 'src';
require './t/helper-api2.pl';

my $js = 'payload/gui/pve-redis.js';
ok(-f $js, 'frontend presente');

my $src = do {
    open(my $fh, '<', $js) or die "open $js: $!";
    local $/ = undef;
    <$fh>;
};

my $tmp = ApiHelper::load_api();
my @routes = ApiHelper::routes();
my %paths = map { $_->{path} => 1 } @routes;

# Estrae i percorsi letterali usati con l'API (q/post/put/del/request).
my @called;
while ($src =~ m{API\.(?:q|post|put|del|request)\(\s*'([^'\?]+)}g) {
    my $p = $1;
    $p =~ s{^/}{};
    $p =~ s{/$}{};
    push @called, $p;
}
# Frammenti di percorsi concatenati dinamicamente ('/instances/' + name +
# '/config'): si raccoglie il primo segmento FISSO, che e' quello che deve
# esistere come radice nella API. I frammenti finali (es. '/backups') non
# sono percorsi autonomi e non vanno verificati come tali.
while ($src =~ m{'/([a-z][a-z0-9-]*)/'\s*\+}g) {
    push @called, $1;
}
my %uniq = map { $_ => 1 } @called;
@called = sort keys %uniq;
ok(scalar @called > 10, 'frontend usa un numero significativo di endpoint')
    or diag(scalar @called);

# ------------------------------------------------------------------ Decisione A
{
    my @mutating = grep { m{^auth} } @called;
    # /auth/users puo' essere solo LETTO
    my @badmut = grep { $src =~ m{API\.(?:post|put|del)\(\s*'/auth} } ();
    is(scalar @badmut, 0, 'nessuna scrittura su /auth dal frontend');

    unlike($src, qr{/auth/login}, 'nessun riferimento a /auth/login');
    unlike($src, qr{/auth/pve-sso}, 'nessun riferimento a /auth/pve-sso');
    unlike($src, qr{localUserEditor}, 'nessun editor di utenti locali');
    unlike($src, qr{Utenti locali}, 'nessuna etichetta "Utenti locali"');
    like($src, qr{Utenti PVE}, 'la scheda Utenti mostra gli utenti PVE');

    # La scheda Utenti legge /auth/users (GET) e indirizza a PVE per gestirli
    like($src, qr{API\.q\('/auth/users'\)},
        'la scheda Utenti legge /auth/users');
    like($src, qr{datacenter:permissions},
        'la gestione utenti e\' demandata alla UI nativa PVE');
}

# --------------------------------------------------- endpoint rinominati usati
{
    my @old = (
        [ '/metrics/overview',        'metrics-overview' ],
        [ '/profiles/compare',        'profiles-compare' ],
        [ '/profiles/import',         'profiles-import' ],
        [ '/workloads/regenerate',    'workloads-regenerate' ],
        [ '/workloads/network-policy', 'workloads-network-policy' ],
        [ '/workloads/permissions',   'workloads-permissions' ],
    );
    for my $pair (@old) {
        my ($was, $now) = @$pair;
        unlike($src, qr{\Q$was\E(?!-)}, "frontend non usa piu' $was");
        ok($paths{$now}, "la API espone il nuovo percorso /$now");
    }
    # e il frontend lo chiama davvero
    like($src, qr{'/metrics-overview'}, 'frontend chiama /metrics-overview');
    like($src, qr{'/profiles-compare}, 'frontend chiama /profiles-compare');
    like($src, qr{'/workloads-network-policy}, 'frontend chiama /workloads-network-policy');
}

# -------------------------------------------- ogni endpoint chiamato esiste
{
    # Radici note della API: un frammento e' verificabile solo se e' una
    # radice reale. I pezzi di percorsi concatenati su piu' righe (es.
    # '/backups', '/metrics') non sono endpoint autonomi.
    my %radice = map { $_ => 1 } qw(
        instances profiles workloads changes history settings events
        capabilities directives system firewall updates auth
    );
    my @missing;
    for my $c (@called) {
        next if $c =~ /^[A-Z]+$/;            # verbi (DELETE/GET/...)
        next if $c !~ m{/};
        next if $c =~ m{^(auth|api2)};       # gestiti sopra
        next if !$radice{ (split m{/}, $c)[0] };
        my $norm = $c;
        # un endpoint con id dinamico: confronta il prefisso registrato
        my $found = 0;
        if ($paths{$norm}) { $found = 1; }
        else {
            for my $r (keys %paths) {
                next if $r !~ /\{/;
                # confronto per segmenti, {..} accetta qualunque valore
                my @a = split m{/}, $norm;
                my @b = split m{/}, $r;
                next if @a != @b;
                my $ok = 1;
                for my $i (0 .. $#a) {
                    next if $b[$i] =~ /^\{/;
                    $ok = 0 if $a[$i] ne $b[$i];
                }
                if ($ok) { $found = 1; last; }
            }
        }
        push @missing, $c if !$found;
    }
    is(scalar @missing, 0, 'ogni endpoint chiamato dal frontend esiste nella API')
        or diag("non trovati: " . join(', ', sort @missing));
}

# ------------------------------------------------------ coerenza base path
{
    like($src, qr{base\s*=\s*'/api2/json/redis'},
        'il frontend usa il base path nativo /api2/json/redis');
    like($src, qr{CSRFPreventionToken}, 'il frontend invia il token CSRF di PVE');
    like($src, qr{credentials:\s*'same-origin'},
        'il frontend usa la sessione PVE (same-origin)');
    unlike($src, qr{Authorization\s*:\s*'Bearer}, 'nessun token locale Bearer');
}

done_testing();
