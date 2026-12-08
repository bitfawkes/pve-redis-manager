#!/usr/bin/perl
# Test di parita' fra PVE::RedisManager::Workloads e prm/workloads.py.
#
# REGOLE DI SICUREZZA:
# - nessuna operazione mutativa sul Redis di produzione;
# - apply_network_policy (crea regole firewall) e' verificata SOLO nel suo
#   rifiuto: gira con PRM_READONLY=1 e deve morire senza toccare nulla;
# - i test che non possono girare senza pvesh/Redis reale sono marcati come
#   tali e non fingono un risultato con mock.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";

use File::Temp ();
use File::Path ();
use JSON::PP ();

my $tmp = File::Temp::tempdir(CLEANUP => 1);
File::Path::make_path("$tmp/var", "$tmp/etc");
$ENV{PRM_HOME}    = $tmp;
# La guardia deve essere attiva PRIMA di caricare il modulo.
$ENV{PRM_READONLY} = 1;

require PVE::RedisManager::Workloads;

# ---------------------------------------------------------------------------
# Preset di permessi
# ---------------------------------------------------------------------------
{
    my $p = PVE::RedisManager::Workloads::perms_presets();
    is_deeply([ sort keys %$p ], [ qw(pubsub ro rw) ],
              'perms_presets: tre preset');

    # il preset rw non deve contenere '-@slow' (in Redis 8 SET/GET sono slow)
    unlike($p->{rw}, qr/-\@slow/, 'preset rw: nessun -\@slow (SET/GET sarebbero negati)');

    # least-privilege: nessun preset concede @admin
    for my $k (keys %$p) {
        unlike($p->{$k}, qr/(?<![-\w])\+\@admin/, "preset $k: non concede +\@admin");
    }

    # rw consente scrittura, ro no
    like($p->{rw}, qr/\+\@write/, 'preset rw: concede \@write');
    unlike($p->{ro}, qr/\+\@write/, 'preset ro: nega \@write');

    # pubsub: solo comandi pub/sub
    like($p->{pubsub}, qr/\+publish/, 'preset pubsub: publish');
    like($p->{pubsub}, qr/\+subscribe/, 'preset pubsub: subscribe');

    is(PVE::RedisManager::Workloads::perms_default(), 'rw',
       'perms_default: rw');
}

# ---------------------------------------------------------------------------
# resolve_perms: valori identici al riferimento Python
# ---------------------------------------------------------------------------
{
    my $rp = \&PVE::RedisManager::Workloads::resolve_perms;
    my $p  = PVE::RedisManager::Workloads::perms_presets();

    is($rp->({ perms => 'rw' }), $p->{rw}, 'resolve_perms: preset rw');
    is($rp->({ perms => 'ro' }), $p->{ro}, 'resolve_perms: preset ro');
    is($rp->({ perms => 'pubsub' }), $p->{pubsub}, 'resolve_perms: preset pubsub');

    # senza perms ne' commands: default rw
    is($rp->({}), $p->{rw}, 'resolve_perms: default rw');
    is($rp->({ perms => '' }), $p->{rw}, 'resolve_perms: perms vuoto -> default');

    # custom con commands
    is($rp->({ perms => 'custom', commands => '+@read -@admin' }),
       '+@read -@admin', 'resolve_perms: custom con commands');

    # perms sconosciuto
    eval { $rp->({ perms => 'boh' }) };
    like($@, qr/perms 'boh' non valido \(rw\|ro\|pubsub\|custom\)/,
         'resolve_perms: perms sconosciuto rifiutato');

    # commands validi
    is($rp->({ commands => '+read' }), '+read', 'resolve_perms: +read');
    is($rp->({ commands => '-@all' }), '-@all', 'resolve_perms: -@all');
    is($rp->({ commands => '+@all -@dangerous' }), '+@all -@dangerous',
       'resolve_perms: piu token');

    # commands non validi: lo stesso token del riferimento Python
    eval { $rp->({ commands => 'BAD TOKEN!' }) };
    like($@, qr/token ACL non valido: 'BAD'/,
         'resolve_perms: token senza segno rifiutato');
    eval { $rp->({ commands => 'read' }) };
    like($@, qr/token ACL non valido: 'read'/,
         'resolve_perms: parola semplice rifiutata');
    eval { $rp->({ commands => '' }) };
    like($@, qr/commands vuoto/, 'resolve_perms: commands vuoto rifiutato');
    eval { $rp->({ commands => '   ' }) };
    like($@, qr/commands vuoto/, 'resolve_perms: commands di soli spazi');
}

# ---------------------------------------------------------------------------
# validate_commands
# ---------------------------------------------------------------------------
{
    my $vc = \&PVE::RedisManager::Workloads::validate_commands;
    is($vc->('  +@read   -@admin  '), '+@read -@admin',
       'validate_commands: normalizza gli spazi');
    is($vc->('+CONFIG|GET'), '+CONFIG|GET', 'validate_commands: accetta pipe') if 0;
    eval { $vc->('+config|get') };
    like($@, qr/token ACL non valido/, 'validate_commands: pipe rifiutata');
    is($vc->('+@read -@write +ping'), '+@read -@write +ping',
       'validate_commands: piu token validi');
}

# ---------------------------------------------------------------------------
# normalize_password
# ---------------------------------------------------------------------------
{
    my $np = \&PVE::RedisManager::Workloads::normalize_password;
    my $h64 = 'a' x 64;
    is($np->($h64), $h64, 'normalize_password: hash gia esadecimale invariato');
    is($np->(''), undef, 'normalize_password: vuoto -> undef');
    is($np->(undef), undef, 'normalize_password: undef -> undef');
    my $h = $np->('segreta');
    like($h, qr/^[0-9a-f]{64}$/, 'normalize_password: chiaro -> sha256');
    is($h, PVE::RedisManager::Acl::acl_hash('segreta'),
       'normalize_password: stesso hash del riferimento');
}

# ---------------------------------------------------------------------------
# rule_equivalent: stessi esiti del Python
# ---------------------------------------------------------------------------
{
    my $re = \&PVE::RedisManager::Workloads::rule_equivalent;
    my $rule = { action => 'ACCEPT', proto => 'tcp', dport => '6379',
                 dest => '10.0.0.1' };

    is($re->({ action => 'ACCEPT', proto => 'tcp', dport => '6379',
               dest => '10.0.0.1' }, $rule), 1, 'rule_equivalent: identiche');
    is($re->({ action => 'ACCEPT', dport => '6379', dest => '10.0.0.1' },
             $rule), 1, 'rule_equivalent: proto assente = wildcard');
    is($re->({ action => 'DROP', proto => 'tcp', dport => '6379',
               dest => '10.0.0.1' }, $rule), 0,
       'rule_equivalent: azione diversa');
    is($re->({ action => 'ACCEPT', proto => 'udp', dport => '6379',
               dest => '10.0.0.1' }, $rule), 0,
       'rule_equivalent: proto diverso');
    is($re->({ action => 'ACCEPT', proto => 'tcp', dport => '6380',
               dest => '10.0.0.1' }, $rule), 0,
       'rule_equivalent: porta diversa');
    is($re->({ action => 'ACCEPT', proto => 'tcp', dport => '6379',
               dest => '10.0.0.2' }, $rule), 0,
       'rule_equivalent: destinazione diversa');

    # regola con sport/source (direzione in)
    my $in = { action => 'ACCEPT', proto => 'tcp', sport => '6379',
               source => '10.0.0.1' };
    is($re->({ action => 'ACCEPT', proto => 'tcp', sport => '6379',
               source => '10.0.0.1' }, $in), 1,
       'rule_equivalent: regola in con sport/source');
}

# ---------------------------------------------------------------------------
# apply_network_policy: DEVE essere bloccata in sola lettura
# ---------------------------------------------------------------------------
{
    my $store = bless { data => { instances => {}, workloads => {} },
                        saves => 0 }, 'MemStore';
    eval { PVE::RedisManager::Workloads::apply_network_policy($store) };
    like($@, qr/vietata: modalita' sola lettura attiva/,
         'apply_network_policy: bloccata (crea regole firewall)');
}

# ---------------------------------------------------------------------------
# get_workload
# ---------------------------------------------------------------------------
{
    my $store = bless { data => { workloads => {
        100 => { vmid => '100', instance => 'koinium', username => 'w100' },
    } } }, 'MemStore';

    my $b = PVE::RedisManager::Workloads::get_workload($store, 100);
    is($b->{instance}, 'koinium', 'get_workload: vmid numerico');
    my $b2 = PVE::RedisManager::Workloads::get_workload($store, '100');
    is($b2->{username}, 'w100', 'get_workload: vmid stringa');
    is(PVE::RedisManager::Workloads::get_workload($store, 999), undef,
       'get_workload: assente -> undef');
}

# ---------------------------------------------------------------------------
# Costanti
# ---------------------------------------------------------------------------
{
    is(PVE::RedisManager::Workloads::pvesh_path(), '/usr/bin/pvesh',
       'pvesh_path');
    like(PVE::RedisManager::Workloads::now(),
         qr/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/, 'now: formato ISO');
}

done_testing();
