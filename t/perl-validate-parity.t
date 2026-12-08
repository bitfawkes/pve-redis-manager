#!/usr/bin/perl
# Parità Validate: Perl vs Python su configurazioni reali e sintetiche.
use strict;
use warnings;
use Test::More;
use lib 'src';
use JSON::PP;
use Digest::MD5 qw(md5_hex);
use Encode qw(decode);

no warnings 'once';

require PVE::RedisManager::Validate;

my $J = JSON::PP->new->canonical->ascii;
# I messaggi Perl possono essere stringhe utf8: la normalizzazione
# avviene in norm_list(), che declassa a byte prima del confronto.

# Rappresentazione stabile di errori/note per il confronto.
sub norm_list {
    my ($list) = @_;
    return join("\n", map {
        my $d = $_;
        join('|', map {
            my $v = defined $d->{$_} ? "$d->{$_}" : '';
            # Tutti i moduli usano `use utf8`: le stringhe sono caratteri.
            # Si convertono in byte UTF-8 una sola volta per il confronto.
            utf8::encode($v) if utf8::is_utf8($v);
            "$_=$v"
        } qw(type directive value message))
    } @$list);
}

my $VERSION = '8.0.2';

# Esegue validate_conf in Python e restituisce la stessa rappresentazione.
sub py_validate {
    my ($text_file) = @_;
    my $py = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm.validate import validate_conf
text = open(sys.argv[1]).read()
r = validate_conf(text, version='$VERSION')
def norm(lst):
    out = []
    for d in lst:
        out.append('|'.join(k+'='+str(d.get(k,'')) for k in ['type','directive','value','message']))
    return '\\\\n'.join(out)
print(json.dumps({'ok': 1 if r['ok'] else 0,
                  'errors': norm(r['errors']),
                  'warnings': norm(r['warnings']),
                  'notes': norm(r['notes']),
                  'caps': r.get('caps')}, sort_keys=True, separators=(',',':'), ensure_ascii=False))
" "$text_file"`;
    chomp $py;
    return $py;
}

sub perl_validate {
    my ($text) = @_;
    my $r = PVE::RedisManager::Validate::validate_conf($text, version => $VERSION);
    my $out = $J->encode({
        ok       => $r->{ok} ? 1 : 0,
        errors   => norm_list($r->{errors}),
        warnings => norm_list($r->{warnings}),
        notes    => norm_list($r->{notes}),
        caps     => $r->{caps},
    });
    # JSON::PP->ascii emette \u00XX sui byte: li riporto a caratteri per
    # confrontarli con l'output Python che usa la stessa convenzione.
    $out =~ s{\\u00([0-9a-f]{2})}{chr(hex($1))}ge;
    return $out;
}

my @cases = (
    ['vuoto', ''],
    ['minimo', "port 6400\nbind 127.0.0.1\n"],
    ['requirepass vuoto', "port 6400\nrequirepass \"\"\n"],
    ['requirepass assente', "port 6400\n"],
    ['requirepass valido', "port 6400\nrequirepass s3cret\n"],
    ['bool sbagliato', "appendonly forse\ntimeout 0\n"],
    ['bool giusto', "appendonly yes\ntimeout 0\n"],
    ['int sbagliato', "maxclients abc\n"],
    ['bytes sbagliato', "maxmemory 12x\n"],
    ['bytes giusto', "maxmemory 2gb\n"],
    ['duration', "repl-timeout 60\n"],
    ['enum errato', "maxmemory-policy nessuna\n"],
    ['enum giusto', "maxmemory-policy allkeys-lru\n"],
    ['databases fuori range', "databases 20\n"],
    ['databases ok', "databases 16\n"],
    ['port fuori range', "port 70000\n"],
    ['save dispari', "save 900\n"],
    ['save ok', "save 900 1\nsave 300 10\n"],
    ['save disabilitato', "save \"\"\n"],
    ['notify errato', "notify-keyspace-events ZZZ\n"],
    ['notify ok', "notify-keyspace-events Ex\n"],
    ['direttiva custom', "port 6400\nmia-direttiva 42\n"],
    ['direttiva rimossa', "port 6400\nmaxmemory-clients 1gb\n"],
    ['direttiva rinominata', "port 6400\nslaveof 127.0.0.1 6379\n"],
    ['sintassi rotta', "port 6400\nrequirepass \"non chiuso\n"],
    ['config reale koinium', undef],
);

for my $c (@cases) {
    my $text = $c->[1];
    if (!defined $text) {
        my $rc = "/etc/pve-redis/koinium/redis.conf";
        if (!-f $rc) { SKIP: { skip 'conf reale non presente', 1 } next }
        $text = do { local (@ARGV, $/) = ($rc); <> };
    }
    my $tf = "/tmp/val-$$.conf";
    open(my $fh, '>:encoding(UTF-8)', $tf); print {$fh} $text; close($fh);

    my $perl = perl_validate($text);
    my $py   = py_validate($tf);
    is($perl, $py, "validate_conf: $c->[0]");
    unlink $tf;
}

# ---------------------------------------------------------------------------
# classify_impact
# ---------------------------------------------------------------------------
my $caps = PVE::RedisManager::Caps::capabilities_for($VERSION);
SKIP: {
    skip 'nessun report di capacità', 3 if !$caps;

    my $changes = {
        maxmemory            => [ '0', '2gb' ],
        'appendonly'         => [ 'no', 'yes' ],
        'vm.overcommit_memory' => [ '0', '1' ],
        'maxclients'         => [ '10000', '20000' ],
        'transparent_hugepage' => [ 'always', 'never' ],
    };

    my $perl = PVE::RedisManager::Validate::classify_impact($changes, $caps);

    my $perl_s = $J->encode({
        hot      => [ sort map { $_->{name} } @{ $perl->{hot} } ],
        restart  => [ sort map { $_->{name} } @{ $perl->{restart} } ],
        os_level => [ sort map { $_->{name} } @{ $perl->{os_level} } ],
        req_restart => $perl->{requires_restart},
        req_os      => $perl->{requires_os},
        req_hw      => $perl->{requires_hardware},
    });

    my $py = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm.validate import classify_impact
from prm.caps import capabilities_for
caps = capabilities_for('$VERSION')
changes = {
 'maxmemory': ('0','2gb'),
 'appendonly': ('no','yes'),
 'vm.overcommit_memory': ('0','1'),
 'maxclients': ('10000','20000'),
 'transparent_hugepage': ('always','never'),
}
r = classify_impact(changes, caps)
print(json.dumps({
 'hot': sorted(c['name'] for c in r['hot']),
 'restart': sorted(c['name'] for c in r['restart']),
 'os_level': sorted(c['name'] for c in r['os_level']),
 'req_restart': 1 if r['requires_restart'] else 0,
 'req_os': 1 if r['requires_os'] else 0,
 'req_hw': 1 if r['requires_hardware'] else 0,
}, sort_keys=True, separators=(',',':')))
"`;
    chomp $py;
    is($perl_s, $py, 'classify_impact identico a Python');
    my $nonhot = !$caps->{directives}{appendonly}{hot};
    is($perl->{requires_restart} ? 1 : 0, $nonhot ? 1 : 0,
       'requires_restart coerente con hot di appendonly');
    ok(scalar(@{ $perl->{os_level} }) == 2, 'due modifiche OS-level');
}

# --- _redis_cli: propagazione dell'esito -----------------------------------
# Una porta chiusa NON deve restituire stringa vuota: il Python distingue il
# guasto dal successo tramite returncode, e cosi' deve fare il Perl.
{
    my $out = PVE::RedisManager::Validate::_redis_cli(1, undef, 'PING');
    is($out, undef, '_redis_cli: porta chiusa -> undef');

    # Nessun test deve toccare Redis di produzione: si verifica solo che una
    # porta non in ascolto fallisca in modo pulito.
    my $out2 = PVE::RedisManager::Validate::_redis_cli(9, undef, 'PING');
    is($out2, undef, '_redis_cli: porta discard -> undef');
}

done_testing();
