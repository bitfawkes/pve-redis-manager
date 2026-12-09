#!/usr/bin/perl
# I conflitti di porta fra istanze devono essere SEGNALATI.
#
# Difetto reale: Instances::verify_port_conflicts() esisteva, era corretta,
# ma NON veniva chiamata da nessuno (codice morto). Due istanze registrate
# sullo stesso numero di porta nello Store non producevano alcun avviso: la
# seconda non partiva (bind rifiutato) e l'utente vedeva solo un generico
# "systemctl start fallito", senza capire che il conflitto era con un'altra
# istanza.
#
# Correzione: il controllo e' collegato a Health::check, che gia' raccoglie
# gli avvisi mostrati nella GUI, come allerte di livello 'critical' (PRS-008).
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

require PVE::RedisManager::Instances;

# ===========================================================================
# 1. verify_port_conflicts rileva la collisione (funzione gia' corretta)
# ===========================================================================
{
    my $st = { data => { instances => {
        a => { name => 'a', port => 6400 },
        b => { name => 'b', port => 6400 },
        c => { name => 'c', port => 6401 },
    } } };
    my $c = PVE::RedisManager::Instances::verify_port_conflicts($st);
    is(scalar(@$c), 1, 'una collisione rilevata');
    is($c->[0]{port}, 6400, 'la porta riportata e\' quella giusta');
    is_deeply([ sort ($c->[0]{a}, $c->[0]{b}) ], [qw(a b)],
        'le due istanze in conflitto sono a e b');
}

# ===========================================================================
# 2. Nessun falso positivo
# ===========================================================================
{
    my $st = { data => { instances => {
        a => { name => 'a', port => 6400 },
        b => { name => 'b', port => 6401 },
        c => { name => 'c', port => 0 },
        d => { name => 'd', port => 0 },
    } } };
    my $c = PVE::RedisManager::Instances::verify_port_conflicts($st);
    is(scalar(@$c), 0, 'nessuna collisione con porte diverse o non assegnate');
}

# ===========================================================================
# 3. Health::check usa il controllo e produce l'allerta PRS-008
# ===========================================================================
{
    my $src = do {
        local $/;
        open(my $fh, '<', File::Spec->catfile($lib, 'PVE', 'RedisManager',
                                              'Health.pm')) or die $!;
        <$fh>;
    };
    my ($check) = $src =~ /(sub check\s*\{.*?\n\}\n)/s;
    ok(defined $check, 'Health::check estratta');
    like($check, qr/verify_port_conflicts/, 'Health::check invoca il controllo');
    like($check, qr/'PRS-008'/, 'l\'allerta ha un codice proprio');
    like($check, qr/'critical'/, 'il livello e\' critical (il servizio non parte)');
    like($check, qr/\$c->\{a\} ne \$name/, 'l\'allerta e\' filtrata sull\'istanza');
}

# ===========================================================================
# 4. Il controllo e' efficiente: niente O(n^2) su strutture grandi
# ===========================================================================
{
    my %i;
    $i{"x$_"} = { name => "x$_", port => 7000 + $_ } for 1 .. 300;
    my $st = { data => { instances => \%i } };
    my $t0 = Time::HiRes::time();
    my $c = PVE::RedisManager::Instances::verify_port_conflicts($st);
    my $ms = (Time::HiRes::time() - $t0) * 1000;
    is(scalar(@$c), 0, '300 istanze distinte: nessun conflitto');
    cmp_ok($ms, '<', 200, "il controllo resta veloce (${ms}ms)");
}

done_testing();
