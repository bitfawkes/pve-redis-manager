#!/usr/bin/perl
# Test di parità: Perl vs Python per i moduli fondamento.
use strict;
use warnings;
use Test::More;
use lib 'src';

use PVE::RedisManager::Paths;
use PVE::RedisManager::Secrets;

# ---------------------------------------------------------------------------
# paths: costanti
# ---------------------------------------------------------------------------
my %expect = (
    var_dir      => '/var/lib/pve-redis-manager/var',
    etc_dir      => '/var/lib/pve-redis-manager/etc',
    store_file   => '/var/lib/pve-redis-manager/var/store.json',
    secret_key   => '/var/lib/pve-redis-manager/etc/secret.key',
    caps_dir     => '/var/lib/pve-redis-manager/var/caps',
    history_dir  => '/var/lib/pve-redis-manager/var/history',
    tmp_dir      => '/var/lib/pve-redis-manager/var/tmp',
    log_dir      => '/var/lib/pve-redis-manager/var/log',
    sys_conf_dir => '/etc/pve-redis',
    sys_data_dir => '/var/lib/pve-redis',
    sys_log_dir  => '/var/log/pve-redis',
    sys_run_dir  => '/run/pve-redis',
    sys_unit_dir => '/etc/systemd/system',
    unit_prefix  => 'pveredis-',
    instance_user_prefix => 'rds-',
    manager_user => 'redismgr',
    default_bind => '127.0.0.1',
    default_port => 8383,
    proxy_secret_file => '/etc/pve-redis/proxy.secret',
    default_redis_port_base => 6379,
    default_redis_bind => '127.0.0.1',
    backup_dir   => '/var/lib/pve-redis-manager/var/backups',
    last_backup_file => '/var/lib/pve-redis-manager/var/LAST_BACKUP',
    backup_timer_prefix => 'pveredis-backup-',
);

for my $fn (sort keys %expect) {
    is(PVE::RedisManager::Paths->$fn(), $expect{$fn}, "paths.$fn");
}

is(PVE::RedisManager::Paths::tmpfiles_skip(), 0, 'tmpfiles_skip default 0');
is(PVE::RedisManager::Paths::proxy_secret(), 'df9966290bf57e6bfd6a1a185d192681f2ce04fb0c83adfc',
   'proxy_secret legge il file reale');

# ---------------------------------------------------------------------------
# secrets: parità con Python
# ---------------------------------------------------------------------------
my @text_cases = (
    "requirepass s3cr3t\n",
    "  masterauth  abc123\n",
    "requirepass\n",
    "# requirepass commentato\n",
    "port 6379\nrequirepass foo\nmaxmemory 1gb\n",
    "",
    "REQUIREPASS upper\n",
);

for my $t (@text_cases) {
    my $perl = PVE::RedisManager::Secrets::redact_text($t);
    my $py = `./venv/bin/python -c "import sys; sys.path.insert(0,'.'); from prm import secrets; sys.stdout.write(secrets.redact_text(sys.argv[1]))" "$t"`;
    is($perl, $py, "redact_text parità: " . ($t =~ s/\n/\\n/gr));
}

# strutture annidate
my $payload = {
    name        => 'koinium',
    requirepass => 'topsecret',
    password    => 'another',
    nested      => { masterauth => 'x', keep => 'visible' },
    list        => [ { secret => 'abc', ok => 1 } ],
    text        => "requirepass hidden\nport 6379\n",
    diff_unified => "-requirepass old\n+port 6400\n",
};
my $perl_out = PVE::RedisManager::Secrets::redact($payload);

use JSON::PP;
my $json = JSON::PP->new->canonical->encode($perl_out);
my $py_json = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm import secrets
p = json.loads(sys.argv[1])
print(json.dumps(secrets.redact(p), sort_keys=True, separators=(',',':')))
" '{"name":"koinium","requirepass":"topsecret","password":"another","nested":{"masterauth":"x","keep":"visible"},"list":[{"secret":"abc","ok":1}],"text":"requirepass hidden\\nport 6379\\n","diff_unified":"-requirepass old\\n+port 6400\\n"}'`;
chomp $py_json;
my $perl_canon = JSON::PP->new->canonical->encode($perl_out);

# DIVERGENZA INTENZIONALE DAL RIFERIMENTO PYTHON
# ---------------------------------------------
# Il campo diff_unified contiene "-requirepass old". Il riferimento Python
# non riconosce la direttiva perche' la riga inizia con '-' (prefisso di
# diff) e lascia la credenziale IN CHIARO. La versione Perl la maschera:
# e' una correzione di sicurezza, non una regressione.
# Si confronta quindi il resto del payload, e si verifica separatamente che
# il campo diff sia mascherato solo nel Perl.
my $perl_no_diff = { %$perl_out };
delete $perl_no_diff->{diff_unified};
my $py_no_diff = JSON::PP->new->canonical->decode($py_json);
delete $py_no_diff->{diff_unified};
is(JSON::PP->new->canonical->encode($perl_no_diff),
   JSON::PP->new->canonical->encode($py_no_diff),
   'redact strutture annidate: identico a Python (escluso diff_unified)');

like($perl_out->{diff_unified}, qr/requirepass \*\*\*/,
    'diff_unified: la credenziale e\' mascherata (Python la lascia in chiaro)');
unlike($perl_out->{diff_unified}, qr/\bold\b/,
    'diff_unified: nessun valore segreto residuo');

# mask_json_credentials
my $cfg = { requirepass => 'abc', 'maxmemory' => '2gb', nested => { password => 'p' } };
my $perl_m = JSON::PP->new->canonical->encode(
    PVE::RedisManager::Secrets::mask_json_credentials($cfg));
my $py_m = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm import secrets
p = json.loads(sys.argv[1])
print(json.dumps(secrets.mask_json_credentials(p), sort_keys=True, separators=(',',':')))
" '{"requirepass":"abc","maxmemory":"2gb","nested":{"password":"p"}}'`;
chomp $py_m;
is($perl_m, $py_m, 'mask_json_credentials: identico a Python');

# is_secret_directive
for my $d (qw(requirepass masterauth MASTERAUTH port maxmemory)) {
    my $perl_v = PVE::RedisManager::Secrets::is_secret_directive($d);
    my $py_v = `./venv/bin/python -c "import sys; sys.path.insert(0,'.'); from prm import secrets; print(1 if secrets.is_secret_directive('$d') else 0)"`;
    chomp $py_v;
    is($perl_v, 0 + $py_v, "is_secret_directive('$d')");
}

done_testing();
