#!/usr/bin/perl
# Le variabili PRM_SYS_* decidono DOVE si scrive e cosa si cancella: un
# valore arbitrario sposterebbe le radici gestite e renderebbe inefficaci le
# guardie di _safe_remove_tree, che confrontano il percorso da rimuovere con
# queste radici.
#
# Difetto reale: Paths::sys_*_dir() usavano _env(), che accetta qualunque
# stringa non vuota. Ereditando PRM_SYS_DATA_DIR=/tmp oppure
# PRM_SYS_DATA_DIR=../qualcosa da un processo padre (o da una unit systemd
# con Environment=), le radici cambiavano e _safe_remove_tree calcolava i
# propri riferimenti su percorsi diversi da quelli reali.
#
# Correzione: _path_env() accetta solo percorsi assoluti "semplici"; tutto il
# resto ricade sul default di produzione.
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

require PVE::RedisManager::Paths;

my %def = (
    PRM_SYS_DATA_DIR => '/var/lib/pve-redis',
    PRM_SYS_LOG_DIR  => '/var/log/pve-redis',
    PRM_SYS_RUN_DIR  => '/run/pve-redis',
    PRM_SYS_CONF_DIR => '/etc/pve-redis',
    PRM_SYS_UNIT_DIR => '/etc/systemd/system',
);
my %fn = (
    PRM_SYS_DATA_DIR => 'sys_data_dir',
    PRM_SYS_LOG_DIR  => 'sys_log_dir',
    PRM_SYS_RUN_DIR  => 'sys_run_dir',
    PRM_SYS_CONF_DIR => 'sys_conf_dir',
    PRM_SYS_UNIT_DIR => 'sys_unit_dir',
);

# 1. Default quando la variabile non e' impostata.
for my $v (sort keys %fn) {
    local $ENV{$v};
    delete $ENV{$v};
    is(PVE::RedisManager::Paths->can($fn{$v})->(), $def{$v},
        "$v assente: default $def{$v}");
}

# 2. Un percorso assoluto valido viene accettato (isolamento dei test).
for my $v (sort keys %fn) {
    local $ENV{$v} = "/tmp/prm-sandbox/$v";
    is(PVE::RedisManager::Paths->can($fn{$v})->(), "/tmp/prm-sandbox/$v",
        "$v assoluto valido: accettato");
}

# 3. Valori pericolosi o malformati: si ricade sul default.
my @bad = (
    'relativo/path',
    '../etc',
    '/var/../etc',
    '/tmp/./x',
    '/',
    '',
    '/tmp/con spazio',
    "/tmp/con\nnewline",
    '/tmp/$(id)',
    '/tmp/;rm -rf /',
);
for my $v (sort keys %fn) {
    for my $b (@bad) {
        local $ENV{$v} = $b;
        my $got = PVE::RedisManager::Paths->can($fn{$v})->();
        (my $shown = $b) =~ s/([^\x20-\x7e])/sprintf("\\x%02x",ord($1))/ge;
        is($got, $def{$v},
            "$v = '$shown' ricade sul default sicuro");
    }
}

# 4. La radice non e' mai relativa ne' contiene '..'.
for my $v (sort keys %fn) {
    local $ENV{$v} = '/a/../../b';
    my $got = PVE::RedisManager::Paths->can($fn{$v})->();
    like($got, qr{\A/}, "$v: risultato sempre assoluto");
    unlike($got, qr{\.\.}, "$v: nessun '..' nel risultato");
}

done_testing();
