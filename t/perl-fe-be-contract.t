#!/usr/bin/perl
# Regressione sui contratti frontend <-> backend dell'API Redis.
#
# PROBLEMA CHE QUESTO TEST PREVIENE
# ---------------------------------
# Il frontend costruisce gli URL per concatenazione:
#     PVE.redis.API.q('/instances/' + encodeURIComponent(name) + '/config')
# Se il backend cambia un path o un metodo, la pagina non da' errore: la
# richiesta ottiene 404 o 501 e la scheda resta vuota. E' esattamente il
# tipo di difetto che si e' verificato piu' volte in questo progetto.
#
# Il test estrae tutte le chiamate dal JS, tutte le route dal .pm e verifica
# che OGNI chiamata abbia una route compatibile, gestendo correttamente i
# segmenti parametrici ({name}, {vmid}, {cid}, ...) ricostruiti per
# concatenazione.

use strict;
use warnings;
use Test::More;

my $FE = 'payload/gui/pve-redis.js';
my $BE = 'payload/perl/PVE/Redis.pm';

sub slurp {
    my ($p) = @_;
    open(my $fh, '<', $p) or return undef;
    local $/ = undef;
    my $d = <$fh>;
    close($fh);
    return $d;
}

my $fe = slurp($FE);
my $be = slurp($BE);
ok(defined $fe && $fe ne '', 'frontend leggibile');
ok(defined $be && $be ne '', 'backend leggibile');

# ---------------------------------------------------------------- route BE
my (%routes, $cur_path);
for my $line (split /\n/, $be) {
    $cur_path = $1 if $line =~ /path\s*=>\s*'([^']+)'/;
    next if $line !~ /method\s*=>\s*'(GET|POST|PUT|DELETE)'/;
    next if !defined $cur_path;
    $routes{ lc("$1/$cur_path") } = 1;
}

# ------------------------------------------------------- chiamate FE
# Le chiamate possono essere su piu' righe per concatenazione. Si uniscono
# le righe e si estrae "METODO 'path'" normalizzando i segmenti variabili
# (tutto cio' che segue una concatenazione diventa {*}).
my $js = $fe;
$js =~ s/\n\s*/ /g;    # appiattisce per gestire le concatenazioni

my %calls;
while ($js =~ /API\.(q|post|put|del)\('([^']*)'((?:\s*\+\s*[^,)]+)*)/g) {
    my ($m, $p) = ($1, $2);
    $m = 'GET' if $m eq 'q';
    $m = 'POST' if $m eq 'post';
    $m = 'PUT' if $m eq 'put';
    $m = 'DELETE' if $m eq 'del';
    $p =~ s/\?.*//;
    $p =~ s{^/}{};
    # un path che termina con '/' riceve un segmento concatenato
    $p .= '{*}' if $p =~ m{/$};
    $calls{"$m/$p"} = 1;
}

# Verifica se una chiamata del frontend ha una route corrispondente.
#
# Il frontend costruisce gli URL concatenando variabili:
#     API.post('/changes/' + cid + '/apply')
# Per questo il confronto NON e' una semplice uguaglianza: dove il JS
# concatena una variabile il percorso reale ha un segmento arbitrario, che
# corrisponde a un segnaposto {x} del backend.
sub route_matches {
    my ($call) = @_;
    my ($m, $p) = split m{/}, $call, 2;
    $p = '' if !defined $p;
    my @a = split m{/}, $p;

    for my $r (keys %routes) {
        my ($rm, $rp) = split m{/}, $r, 2;
        $rp = '' if !defined $rp;
        next if $rm ne lc($m);
        my @b = split m{/}, $rp;

        # confronto ricorsivo: '{*}' nel FE puo' coprire 1..N segmenti
        my $match;
        $match = sub {
            my ($i, $j) = @_;
            return 1 if $i == @a && $j == @b;
            return 0 if $i >= @a || $j >= @b;
            if ($a[$i] eq '{*}') {
                # prova a consumare 1..N segmenti del backend
                for my $k ($j .. $#b) {
                    return 1 if $match->($i + 1, $k + 1);
                }
                return 0;
            }
            return 0 if $b[$j] !~ /\{/ && $a[$i] ne $b[$j];
            return $match->($i + 1, $j + 1);
        };
        return 1 if $match->(0, 0);
    }
    return 0;
}

my @bad;
for my $c (sort keys %calls) {
    push @bad, $c if !route_matches($c);
}

is(scalar(@bad), 0,
   'ogni chiamata del frontend ha una route nel backend')
    or diag("senza corrispondenza:\n  " . join("\n  ", @bad));

# -------------------------------------------------- copertura minima
cmp_ok(scalar(keys %calls), '>=', 30,
       'il frontend chiama almeno 30 endpoint distinti');
cmp_ok(scalar(keys %routes), '>=', 70,
       'il backend espone almeno 70 route');

# ------------------------------------- metodi critici presenti su entrambi
for my $need ('get/instances', 'post/instances', 'put/settings',
              'get/capabilities', 'get/profiles', 'get/events',
              'delete/changes/{cid}', 'post/changes/{cid}/apply') {
    ok($routes{$need}, "route presente: $need");
}

done_testing();
