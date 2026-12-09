#!/usr/bin/perl
# La route PUT /instances/{name} deve essere realmente utilizzabile.
#
# Difetti riprodotti sul sistema:
#
# 1) properties conteneva solo `name`. Con additionalProperties => 1 ma senza
#    dichiarare i campi, pvesh non genera alcuna opzione e la route risponde
#    "Unknown option: port": update_instance era irraggiungibile via API.
#
# 2) Dopo un cambio di porta il redis.conf veniva riscritto ma il servizio
#    non veniva riavviato: lo Store e il conf dicevano 6402 mentre Redis
#    ascoltava ancora su 6401, stato incoerente e ogni controllo falliva.
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $api  = File::Spec->catfile($root, 'payload', 'perl', 'PVE', 'Redis.pm');
my $inst = File::Spec->catfile($root, 'src', 'PVE', 'RedisManager',
                               'Instances.pm');
plan skip_all => 'sorgenti non trovati' if !-e $api || !-e $inst;

my $api_code  = do { local $/; open(my $f, '<', $api)  or die $!; <$f> };
my $inst_code = do { local $/; open(my $f, '<', $inst) or die $!; <$f> };

# 1. La route dichiara i campi modificabili
my ($route) = $api_code =~ /(name\s*=>\s*'instance_update'.*?\n\);\n)/s;
ok(defined $route, 'route instance_update trovata');

for my $field (qw(port bind guest_bind binary resources)) {
    like($route, qr/\b\Q$field\E\s*=>\s*\{/,
        "la route dichiara '$field' come proprieta' modificabile");
}

like($route, qr/method\s*=>\s*'PUT'/,
    'il metodo e\' PUT (coerente con update_instance)');
like($route, qr/additionalProperties/,
    'additionalProperties resta per i campi liberi');

# 2. update_instance riavvia il servizio attivo dopo un cambio di bind/port
my ($upd) = $inst_code =~ /(sub update_instance\s*\{.*?\n\}\n)/s;
ok(defined $upd, 'update_instance estratta');

like($upd, qr/control\s*\(\s*\$store\s*,\s*\$name\s*,\s*'restart'\s*\)/,
    'la configurazione applicata riavvia il servizio');
like($upd, qr/was_active/, 'il riavvio avviene solo se l\'istanza era attiva');
like($upd, qr/configurazione applicata/, 'il riavvio viene registrato');

# Un'istanza ferma non deve essere avviata implicitamente.
like($upd, qr/istanza ferma/, 'istanza ferma: nessun avvio implicito');

# L'ownership del conf deve restare root:<gruppo> anche dopo la riscrittura.
like($upd, qr/_fix_conf_ownership\s*\(\s*\$inst->\{conf_path\}/,
    'l\'ownership del conf viene ripristinata dopo la riscrittura');

done_testing();
