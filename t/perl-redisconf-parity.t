#!/usr/bin/perl
# Parità RedisConf: Perl vs Python su testi reali e sintetici.
use strict;
use warnings;
use Test::More;
use lib 'src';
use JSON::PP;

require PVE::RedisManager::RedisConf;

my $J = JSON::PP->new->canonical;

# ---------------------------------------------------------------------------
# 1. split_args: casi di sdssplitargs
# ---------------------------------------------------------------------------
my @split_cases = (
    ['port 6400'],
    ['save 900 1'],
    ['save ""'],
    ['requirepass "a b c"'],
    ["requirepass 'x\\'y'"],
    ['appendonly yes   # commento'],
    ['a "b\\nc" d'],
    ['a "b\\x41c"'],
    ['maxmemory 2gb'],
    ['  client-output-buffer-limit normal 0 0 0  '],
    ['logfile ""'],
);

for my $c (@split_cases) {
    my ($args, $err) = PVE::RedisManager::RedisConf::split_args($c->[0], 1);
    my $perl_json = $J->encode($err ? { error => $err } : { args => $args });
    # l'argomento va passato via file: la shell interpreterebbe i backslash
    my $argf = "/tmp/rc-arg.$$";
    open(my $af, '>:encoding(UTF-8)', $argf); print {$af} $c->[0]; close($af);
    my $py = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm.redisconf import split_args, ConfParseError
text = open(sys.argv[1]).read()
try:
    print(json.dumps({'args': split_args(text, 1)}, sort_keys=True, separators=(',',':')))
except ConfParseError as e:
    print(json.dumps({'error': str(e)}, sort_keys=True, separators=(',',':')))
" "$argf"`;
    chomp $py;
    unlink $argf;
    is($perl_json, $py, "split_args: $c->[0]");
}

# ---------------------------------------------------------------------------
# 2. normalize_redis_value
# ---------------------------------------------------------------------------
my @norm_cases = (
    ['maxmemory',   '2gb'],
    ['maxmemory',   '512mb'],
    ['maxmemory',   '1.5gb'],
    ['maxmemory',   '1073741824'],
    ['appendonly',  'yes'],
    ['appendonly',  'on'],
    ['appendonly',  'true'],
    ['appendonly',  '1'],
    ['appendonly',  'no'],
    ['appendonly',  'off'],
    ['appendonly',  'false'],
    ['appendonly',  '0'],
    ['maxclients',  '10000'],
    ['logfile',     '/var/log/x.log'],
    ['repl-backlog-size', '1mb'],
    ['proto-max-bulk-len', '512mb'],
    ['client-query-buffer-limit', '1073741824'],
    ['active-defrag-ignore-bytes', '100mb'],
    ['save',        '900 1'],
);

for my $c (@norm_cases) {
    my $perl_v = PVE::RedisManager::RedisConf::normalize_redis_value(@$c);
    my $perl_j = $J->encode({ v => $perl_v });
    my $py = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm.redisconf import normalize_redis_value
v = normalize_redis_value(sys.argv[1], sys.argv[2])
print(json.dumps({'v': v}, sort_keys=True, separators=(',',':')))
" "$c->[0]" "$c->[1]"`;
    chomp $py;
    is($perl_j, $py, "normalize($c->[0], $c->[1])");
}

# ---------------------------------------------------------------------------
# 3. parse + text round-trip su un conf reale
# ---------------------------------------------------------------------------
my $real_conf = "/etc/pve-redis/koinium/redis.conf";
SKIP: {
    skip 'conf reale non presente', 6 if !-f $real_conf;
    my $text = do { local (@ARGV, $/) = ($real_conf); <> };

    my $perl = PVE::RedisManager::RedisConf->new(text => $text);
    my $perl_text = $perl->text();
    ok(length($perl_text) > 0, 'text() produce output');

    my $py_text = `./venv/bin/python -c "
import sys
sys.path.insert(0,'.')
from prm.redisconf import RedisConf
c = RedisConf(text=open(sys.argv[1]).read())
sys.stdout.write(c.text())
" "$real_conf"`;
    is($perl_text, $py_text, 'round-trip text() identico a Python');

    # names()
    my $perl_names = $J->encode($perl->names());
    my $py_names = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm.redisconf import RedisConf
c = RedisConf(text=open(sys.argv[1]).read())
print(json.dumps(c.names(), sort_keys=True, separators=(',',':')))
" "$real_conf"`;
    chomp $py_names;
    is($perl_names, $py_names, 'names() identico a Python');

    # get per ogni direttiva
    my $mismatch = 0;
    my $checked = 0;
    for my $n (@{ $perl->names() }) {
        $checked++;
        my $pv = $perl->get($n);
        my $pj = $J->encode($pv);
        my $py = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm.redisconf import RedisConf
c = RedisConf(text=open(sys.argv[1]).read())
print(json.dumps(c.get(sys.argv[2]), sort_keys=True, separators=(',',':'), ensure_ascii=False))
" "$real_conf" "$n"`;
        chomp $py;
        if ($pj ne $py) { $mismatch++; diag("get($n): perl=$pj py=$py") if $mismatch <= 3; }
    }
    is($mismatch, 0, "get() identico per tutte le $checked direttive");

    # dict_view
    my $perl_dv = $J->encode($perl->dict_view());
    my $py_dv = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm.redisconf import RedisConf
c = RedisConf(text=open(sys.argv[1]).read())
print(json.dumps(c.dict_view(), sort_keys=True, separators=(',',':'), ensure_ascii=False))
" "$real_conf"`;
    chomp $py_dv;
    is($perl_dv, $py_dv, 'dict_view() identico a Python');

    # set + round-trip
    $perl->set('maxmemory', '4gb');
    my $perl_after = $perl->text();
    my $py_after = `./venv/bin/python -c "
import sys
sys.path.insert(0,'.')
from prm.redisconf import RedisConf
c = RedisConf(text=open(sys.argv[1]).read())
c.set('maxmemory', '4gb')
sys.stdout.write(c.text())
" "$real_conf"`;
    is($perl_after, $py_after, 'set() identico a Python');

    # delete
    my $perl_del = $perl->delete('maxmemory');
    my $py_del = `./venv/bin/python -c "
import sys
sys.path.insert(0,'.')
from prm.redisconf import RedisConf
c = RedisConf(text=open(sys.argv[1]).read())
print(c.delete('maxmemory'))
" "$real_conf"`;
    chomp $py_del;
    is($perl_del, 0 + $py_del, 'delete() identico a Python');
}

done_testing();
