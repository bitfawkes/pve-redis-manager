#!/usr/bin/perl
# write_unit non deve permettere l'iniezione di direttive nella unit systemd.
#
# write_unit() interpola valori nel testo della unit:
#   "MemoryMax=$res{memory_max}", "CPUQuota=$res{cpu_quota}%",
#   "ExecStart=$binary $conf_path", "ReadWritePaths=$data_dir ..."
# _validate_resources() controlla le risorse a monte, ma write_unit e' una
# funzione pubblica chiamata da piu' punti (create e update) e la garanzia
# non deve dipendere dal fatto che ogni chiamante si ricordi di validare.
# Il file prodotto finisce in /etc/systemd/system: una riga in piu' e' una
# direttiva in piu' (es. ExecStartPre arbitrario), quindi esecuzione di
# comandi come root al prossimo avvio dell'istanza.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

require PVE::RedisManager::Instances;

my $tmp = tempdir(CLEANUP => 1);

sub base {
    return (
        name      => 'probe',
        unit_path => File::Spec->catfile($tmp, 'probe.service'),
        binary    => '/bin/redis-server',
        conf_path => '/etc/pve-redis/probe/redis.conf',
        user      => 'rds-probe',
        data_dir  => '/var/lib/pve-redis/probe',
        log_dir   => '/var/log/pve-redis/probe',
        run_dir   => '/run/pve-redis/probe',
        resources => {},
    );
}

sub write_with {
    my (%over) = @_;
    my %a = base();
    $a{$_} = $over{$_} for keys %over;
    return PVE::RedisManager::Instances::write_unit(
        @a{qw(name unit_path binary conf_path user data_dir log_dir run_dir
              resources)});
}

# ===========================================================================
# 1. Valori legittimi: la unit viene scritta correttamente
# ===========================================================================
{
    my $unit = eval { write_with(resources => {
        memory_max => '512M', cpu_quota => 200, io_weight => 100 }) };
    ok(defined $unit, 'unit scritta con risorse legittime') or diag($@);
    like($unit, qr/^MemoryMax=512M$/m, 'MemoryMax presente');
    like($unit, qr/^CPUQuota=200%$/m, 'CPUQuota presente');
    like($unit, qr/^IOWeight=100$/m, 'IOWeight presente');
    like($unit, qr/^ExecStart=\/bin\/redis-server /m, 'ExecStart corretto');
}

# ===========================================================================
# 2. Nuova direttiva iniettata tramite i valori delle risorse
# ===========================================================================
{
    for my $case (
        [ memory_max => "512M\nExecStartPre=/bin/sh -c 'id'", 'MemoryMax' ],
        [ cpu_quota  => "200\nExecStartPre=/bin/sh",          'CPUQuota'  ],
        [ io_weight  => "100\nExecStartPre=/bin/sh",          'IOWeight'  ],
    ) {
        my ($field, $value, $label) = @$case;
        my $ok = eval { write_with(resources => { $field => $value }); 1 };
        ok(!$ok, "$label: valore con a capo rifiutato");
        like($@, qr/non valida per la unit/, 'il messaggio lo dichiara');
    }
}

# ===========================================================================
# 3. Nuova direttiva iniettata tramite i percorsi e l'utente
# ===========================================================================
{
    my @cases = (
        [ binary    => "/bin/redis-server\nExecStartPre=/bin/sh" ],
        [ conf_path => "/etc/pve-redis/x/redis.conf\nExecStartPre=/bin/sh" ],
        [ user      => "rds-x\nExecStartPre=/bin/sh" ],
        [ data_dir  => "/var/lib/pve-redis/x\nExecStartPre=/bin/sh" ],
        [ log_dir   => "/var/log/pve-redis/x\nExecStartPre=/bin/sh" ],
        [ run_dir   => "/run/pve-redis/x\nExecStartPre=/bin/sh" ],
    );
    for my $c (@cases) {
        my $ok = eval { write_with($c->[0] => $c->[1]); 1 };
        ok(!$ok, "$c->[0]: valore con a capo rifiutato");
    }
    # Anche uno spazio nell'utente romperebbe la direttiva User=/Group=.
    my $ok = eval { write_with(user => 'rds x'); 1 };
    ok(!$ok, 'user: spazio rifiutato');
}

# ===========================================================================
# 4. Il file non viene scritto quando la validazione fallisce
# ===========================================================================
{
    my $p = File::Spec->catfile($tmp, 'nope.service');
    unlink $p;
    eval { write_with(unit_path => $p,
                      resources => { memory_max => "1G\nXX=1" }) };
    ok(!-e $p, 'nessun file unit creato quando un valore e\' invalido');
}

done_testing();
