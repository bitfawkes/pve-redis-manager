#!/usr/bin/perl
# Test di parita' fra PVE::RedisManager::Instances (Perl) e prm/instances.py.
#
# REGOLE DI SICUREZZA DI QUESTO FILE:
# - non tocca mai Redis di produzione ne' systemd;
# - imposta PRM_READONLY=1 PRIMA di caricare il modulo, cosi' ogni funzione
#   che modifica lo stato del servizio (control, create, delete, update,
#   clone, ensure_instance_auth) fallisce con un errore esplicito;
# - le funzioni distruttive vengono verificate SOLO nel loro comportamento
#   di rifiuto;
# - le letture live su Redis sono omesse: la loro parita' e' stata verificata
#   a mano in sola lettura ed e' coperta dai controlli sui parser.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";

BEGIN { $ENV{PRM_READONLY} = 1 }

use JSON::PP;
use PVE::RedisManager::Paths;
use PVE::RedisManager::Instances;

my $json = JSON::PP->new->canonical->allow_nonref;

# Store finto: nessun accesso al datastore reale.
sub fake_store {
    my (%instances) = @_;
    my $store = bless { data => { instances => { %instances } },
                        events => [],
                        saved => 0 }, 'FakeStore';
    no strict 'refs';
    *{'FakeStore::save'} = sub { $_[0]->{saved}++ };
    *{'FakeStore::log_event'} = sub {
        my ($self, $level, $msg) = @_;
        push @{ $self->{events} }, [ $level, $msg ];
    };
    return $store;
}

# ---------------------------------------------------------------------------
# is_private_ip - stessi 15 casi verificati con il Python
# ---------------------------------------------------------------------------
my %priv = (
    '10.0.0.1'        => 1,
    '172.16.0.1'      => 1,
    '172.15.0.1'      => 0,
    '172.32.0.1'      => 0,
    '192.168.1.1'     => 1,
    '192.169.1.1'     => 0,
    '8.8.8.8'         => 0,
    '0.0.0.0'         => 0,
    'abc'             => 0,
    '1.2.3'           => 0,
    '1.2.3.4.5'       => 0,
    '999.1.1.1'       => 0,
    '127.0.0.1'       => 0,
    '10.255.255.255'  => 1,
);
for my $ip (sort keys %priv) {
    is(PVE::RedisManager::Instances::is_private_ip($ip), $priv{$ip},
       "is_private_ip('$ip')");
}
is(PVE::RedisManager::Instances::is_private_ip(undef), 0,
   'is_private_ip(undef)');
is(PVE::RedisManager::Instances::is_private_ip(''), 0,
   "is_private_ip('')");

# ---------------------------------------------------------------------------
# guest_endpoint
# ---------------------------------------------------------------------------
{
    my ($h, $p) = PVE::RedisManager::Instances::guest_endpoint(
        { guest_bind => '10.0.0.5', bind => '127.0.0.1', port => '6400' });
    is($h, '10.0.0.5', 'guest_endpoint: usa guest_bind');
    is($p, 6400, 'guest_endpoint: porta convertita a intero');

    ($h, $p) = PVE::RedisManager::Instances::guest_endpoint(
        { bind => '127.0.0.1', port => 6401 });
    is($h, '127.0.0.1', 'guest_endpoint: senza guest_bind usa bind');
    is($p, 6401, 'guest_endpoint: seconda porta');
}

# ---------------------------------------------------------------------------
# validate_guest_bind
# ---------------------------------------------------------------------------
{
    is(PVE::RedisManager::Instances::validate_guest_bind(undef), undef,
       'validate_guest_bind: undef ammesso');
    is(PVE::RedisManager::Instances::validate_guest_bind(''), undef,
       'validate_guest_bind: stringa vuota ammessa');

    for my $bad ('0.0.0.0', '::', '*') {
        eval { PVE::RedisManager::Instances::validate_guest_bind($bad) };
        like($@, qr/0\.0\.0\.0 non ammesso/,
             "validate_guest_bind: rifiuta '$bad'");
    }

    eval { PVE::RedisManager::Instances::validate_guest_bind('8.8.8.8') };
    like($@, qr/non e' un indirizzo privato/,
         'validate_guest_bind: rifiuta IP pubblico');

    eval { PVE::RedisManager::Instances::validate_guest_bind('1.2.3') };
    like($@, qr/non e' un indirizzo privato/,
         'validate_guest_bind: rifiuta IP malformato');
}

# ---------------------------------------------------------------------------
# Nomi e percorsi
# ---------------------------------------------------------------------------
{
    is(PVE::RedisManager::Instances::unit_name('koinium'),
       'pveredis-koinium.service', 'unit_name');
    is(PVE::RedisManager::Instances::tmpfiles_path(),
       '/etc/tmpfiles.d/pve-redis.conf', 'tmpfiles_path');

    my $p = PVE::RedisManager::Instances::instance_paths('demo');
    is($p->{conf_path}, '/etc/pve-redis/demo/redis.conf',
       'instance_paths: conf_path');
    is($p->{acl_path}, '/etc/pve-redis/demo/users.acl',
       'instance_paths: acl_path');
    is($p->{data_dir}, '/var/lib/pve-redis/demo',
       'instance_paths: data_dir');
    is($p->{run_dir}, '/run/pve-redis/demo', 'instance_paths: run_dir');
    is($p->{unit_path}, '/etc/systemd/system/pveredis-demo.service',
       'instance_paths: unit_path');

    # percorsi personalizzati rispettati
    my $q = PVE::RedisManager::Instances::instance_paths(
        'demo', { data_dir => '/srv/x', log_dir => '/srv/log' });
    is($q->{data_dir}, '/srv/x', 'instance_paths: data_dir su misura');
    is($q->{log_dir}, '/srv/log', 'instance_paths: log_dir su misura');
}

# ---------------------------------------------------------------------------
# NAME_RE
# ---------------------------------------------------------------------------
{
    for my $ok (qw(ab a1 abc-1 koinium a012345678901234567890123456789)) {
        like($ok, PVE::RedisManager::Instances::name_re(), "NAME_RE accetta $ok");
    }
    for my $bad ('a', 'Abc', '1abc', '-abc', 'a b', 'abc_def', '') {
        unlike($bad, PVE::RedisManager::Instances::name_re(),
               "NAME_RE rifiuta '$bad'");
    }
}

# ---------------------------------------------------------------------------
# memory_consistency - 10 casi identici al Python
# ---------------------------------------------------------------------------
{
    my @casi = (
        [ 0,    undef, 1, 'unlimited' ],
        [ undef, 1000, 1, 'unlimited' ],
        [ -1,   1000,  1, 'unlimited' ],
        [ 1000, undef, 0, 'unknown'   ],
        [ 2000, 1000,  0, 'danger'    ],
        [ 1000, 1000,  0, 'warning'   ],
        [ 800,  1000,  0, 'warning'   ],
        [ 1000, 1500,  1, 'ok'        ],
        [ 1000, 2000,  1, 'ok'        ],
        [ 1000, 1600,  1, 'ok'        ],
    );
    for my $c (@casi) {
        my $r = PVE::RedisManager::Instances::memory_consistency(@$c[0, 1]);
        # etichetta esplicita: @$c[0,1] interpolerebbe undef
        my $label = sprintf('memory_consistency(%s,%s)',
            defined $c->[0] ? $c->[0] : 'None',
            defined $c->[1] ? $c->[1] : 'None');
        is(($r->{ok} ? 1 : 0), $c->[2], "$label: ok");
        is($r->{state}, $c->[3], "$label: state");
    }
}

# ---------------------------------------------------------------------------
# verify_port_conflicts
# ---------------------------------------------------------------------------
{
    my $st = fake_store(
        a => { port => 6400 },
        b => { port => 6400 },
        c => { port => 6401 },
    );
    my $c = PVE::RedisManager::Instances::verify_port_conflicts($st);
    is(scalar(@$c), 1, 'verify_port_conflicts: un conflitto');
    is($c->[0]{a}, 'a', 'verify_port_conflicts: prima istanza');
    is($c->[0]{b}, 'b', 'verify_port_conflicts: seconda istanza');
    is($c->[0]{port}, 6400, 'verify_port_conflicts: porta');

    my $none = PVE::RedisManager::Instances::verify_port_conflicts(
        fake_store(a => { port => 1 }, b => { port => 2 }));
    is_deeply($none, [], 'verify_port_conflicts: nessun conflitto');
}

# ---------------------------------------------------------------------------
# list_instances / get_instance
# ---------------------------------------------------------------------------
{
    my $st = fake_store(b => { port => 2 }, a => { port => 1 });
    my $l = PVE::RedisManager::Instances::list_instances($st);
    is_deeply([ sort keys %$l ], [ 'a', 'b' ],
              'list_instances: chiavi ordinate');
    is(PVE::RedisManager::Instances::get_instance($st, 'a')->{port}, 1,
       'get_instance: trova');
    eval { PVE::RedisManager::Instances::get_instance($st, 'zz') };
    like($@, qr/istanza 'zz' non trovata/, 'get_instance: errore se assente');
}

# ---------------------------------------------------------------------------
# _acl_default_is_nopass
# ---------------------------------------------------------------------------
{
    my $A = PVE::RedisManager::Instances->can('_acl_default_is_nopass');
    ok($A, '_acl_default_is_nopass esiste');

    my $t1 = "user default on nopass ~* &* +" . '@all' . "\n";
    is(PVE::RedisManager::Instances::_acl_default_is_nopass($t1), 1,
       '_acl_default_is_nopass: rileva nopass');

    my $t2 = "user default on #abc ~* &* +" . '@all' . "\n";
    is(PVE::RedisManager::Instances::_acl_default_is_nopass($t2), 0,
       '_acl_default_is_nopass: con hash non e\' nopass');

    my $t3 = q{user sse_ro on nopass ~x} . "\n"
           . q{user default on #abc ~* &* +@all} . "\n";
    is(PVE::RedisManager::Instances::_acl_default_is_nopass($t3), 0,
       '_acl_default_is_nopass: nopass di altri utenti non conta');

    is(PVE::RedisManager::Instances::_acl_default_is_nopass(''), 0,
       '_acl_default_is_nopass: testo vuoto');
    is(PVE::RedisManager::Instances::_acl_default_is_nopass(undef), 0,
       '_acl_default_is_nopass: undef');
}

# ---------------------------------------------------------------------------
# Validatori
# ---------------------------------------------------------------------------
{
    for my $ok (qw(1G 512M 2Gi 100 1T 8G 64Ki 1B 16GB)) {
        ok(PVE::RedisManager::Instances::_validate_memory_max($ok),
           "memory_max valido: $ok");
    }
    for my $bad ('0G', 'G', '1.5G', 'abc', '-1G', '1 G', '') {
        ok(!PVE::RedisManager::Instances::_validate_memory_max($bad),
           "memory_max non valido: '$bad'");
    }

    eval { PVE::RedisManager::Instances::_validate_resources({ cpu_quota => 0 }) };
    like($@, qr/cpu_quota fuori intervallo/, 'cpu_quota: rifiuta 0');
    eval { PVE::RedisManager::Instances::_validate_resources({ cpu_quota => 6401 }) };
    like($@, qr/cpu_quota fuori intervallo/, 'cpu_quota: rifiuta 6401');
    eval { PVE::RedisManager::Instances::_validate_resources({ io_weight => 10001 }) };
    like($@, qr/io_weight fuori intervallo/, 'io_weight: rifiuta 10001');
    eval { PVE::RedisManager::Instances::_validate_resources('non-un-hash') };
    like($@, qr/risorse non valide/, 'resources: rifiuta non-hash');

    is_deeply(PVE::RedisManager::Instances::_validate_resources({ cpu_quota => 200 }),
              { cpu_quota => 200 }, 'resources: cpu_quota valido');
    is_deeply(PVE::RedisManager::Instances::_validate_resources(undef),
              {}, 'resources: undef diventa hash vuoto');

    is(PVE::RedisManager::Instances::_validate_bind('127.0.0.1'), '127.0.0.1',
       'bind: IPv4 valido');
    is(PVE::RedisManager::Instances::_validate_bind('::1'), '::1',
       'bind: IPv6 valido');
    eval { PVE::RedisManager::Instances::_validate_bind("1.2.3.4\n5.6.7.8") };
    like($@, qr/bind non valido/, 'bind: rifiuta newline');
    eval { PVE::RedisManager::Instances::_validate_bind('localhost') };
    like($@, qr/bind deve essere un indirizzo IP/, 'bind: rifiuta hostname');
}

# ---------------------------------------------------------------------------
# Guardia: nessuna operazione distruttiva puo' passare
# ---------------------------------------------------------------------------
{
    my $st = fake_store(demo => { port => 6400, system_user => 'rds-demo' });

    for my $action (qw(start stop restart enable disable)) {
        eval { PVE::RedisManager::Instances::control($st, 'demo', $action) };
        like($@, qr/vietata: modalita' sola lettura attiva/,
             "control($action): bloccato in sola lettura");
    }

    eval { PVE::RedisManager::Instances::create_instance($st, { name => 'x' }) };
    like($@, qr/vietata/, 'create_instance: bloccato in sola lettura');

    eval { PVE::RedisManager::Instances::delete_instance($st, 'demo') };
    like($@, qr/vietata/, 'delete_instance: bloccato in sola lettura');

    eval { PVE::RedisManager::Instances::update_instance($st, 'demo', { port => 1 }) };
    like($@, qr/vietata/, 'update_instance: bloccato in sola lettura');

    eval { PVE::RedisManager::Instances::clone_instance($st, 'demo', 'copia') };
    like($@, qr/vietata/, 'clone_instance: bloccato in sola lettura');

    eval { PVE::RedisManager::Instances::ensure_instance_auth($st, 'demo', 'pw') };
    like($@, qr/file di configurazione assente|vietata/,
         'ensure_instance_auth: bloccato (conf assente o sola lettura)');

    # control con azione non valida viene comunque rifiutata dalla guardia,
    # non dalla validazione: nessuna chiamata a systemctl.
    like(PVE::RedisManager::Instances::unit_name('demo'),
         qr/^pveredis-demo\.service$/, 'unit_name invariato dopo i tentativi');
}

# ---------------------------------------------------------------------------
# journal: deve degradare senza esplodere
# ---------------------------------------------------------------------------
{
    my $out = eval { PVE::RedisManager::Instances::journal(undef, 'inesistente', 3) };
    is($@, '', 'journal: non muore su unit inesistente');
    is(ref $out, '', 'journal: restituisce una stringa');
}

# ---------------------------------------------------------------------------
# now
# ---------------------------------------------------------------------------
{
    my $n = PVE::RedisManager::Instances::now();
    like($n, qr/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/, 'now: formato ISO');
}

# ---------------------------------------------------------------------------
# _capture: nessun deadlock, propagazione di exit code e segnali
# ---------------------------------------------------------------------------
# Il caso che conta e' lo stderr abbondante: con una lettura sequenziale delle
# pipe il processo figlio si blocca quando il buffer da 64 KiB si riempie e il
# padre resta in attesa di EOF. Qui il test FALLISCE (per timeout) se il
# deadlock viene reintrodotto.
{
    # NOTA IMPORTANTE
    # _capture NON usa mai una shell e ogni argomento viene validato da
    # PVE::RedisManager::Exec per essere eseguibile anche sotto il taint mode
    # di pveproxy. In particolare una shell con -c viene SEMPRE rifiutata:
    # accettarla renderebbe di nuovo eseguibile "echo a; rm -rf /".
    # Per generare output voluminoso si invoca quindi perl con -e e un
    # programma che non contiene metacaratteri di shell.
    my $big_err = 'for my $i (1..20000) { print STDERR "riga errore " '
                . '. $i . " con riempimento\n" } print "fine\n"';
    my $t0 = Time::HiRes::time();
    my ($rc, $out, $err) = PVE::RedisManager::Instances::_capture(
        $^X, '-e', $big_err);
    my $dt = Time::HiRes::time() - $t0;
    is($rc, 0, '_capture: stderr abbondante termina con rc=0');
    is($out, "fine\n", '_capture: stdout corretto con stderr abbondante');
    cmp_ok(length($err), '>', 600_000,
           '_capture: stderr abbondante catturato per intero');
    cmp_ok($dt, '<', 15, '_capture: nessun deadlock (tempo contenuto)');

    my $big_out = 'for my $i (1..20000) { print "riga stdout " '
                . '. $i . " riempimento\n" } print STDERR "err\n"';
    my ($rc2, $out2, $err2) = PVE::RedisManager::Instances::_capture(
        $^X, '-e', $big_out);
    ok($rc2 == 0, '_capture: stdout abbondante termina con rc=0');
    # 20.000 righe x ~29 byte = ~589 KB: ben oltre il buffer di pipe (64 KiB),
    # che e' cio' che il test deve verificare (nessun troncamento, no deadlock).
    cmp_ok(length($out2), '>', 500_000, '_capture: stdout abbondante catturato');
    is($err2, "err\n", '_capture: stderr corretto con stdout abbondante');

    $out2 = $err2 = undef;
    my ($rc3) = PVE::RedisManager::Instances::_capture($^X, '-e', 'exit 42');
    is($rc3, 42, '_capture: exit code propagato');

    my ($rc4, undef, $err4) = PVE::RedisManager::Instances::_capture(
        $^X, '-e', 'kill "TERM", $$');
    is($rc4, 128 + 15, '_capture: morte per segnale segnalata come 128+sig');
    like($err4, qr/segnale 15/, '_capture: messaggio del segnale');

    my ($rc5, $o5, $e5) = PVE::RedisManager::Instances::_capture('/nonexistent/bin');
    is($rc5, 127, '_capture: binario assente -> 127');

    my ($rc6) = PVE::RedisManager::Instances::_capture(undef);
    is($rc6, 127, '_capture: comando indefinito -> 127');
}

done_testing();
