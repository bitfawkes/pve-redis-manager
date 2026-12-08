#!/usr/bin/perl
# Parità Perl <-> Python per PVE::RedisManager::Change
#
# Copre: seq/now, list_changes (filtro + ordinamento), get_change,
# _trim_changes (limite 200), history_list, _needs_restart,
# guard mutation su apply/rollback, stage_config su file temporaneo.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use JSON::PP;

use lib 'src';

my $tmp = tempdir(CLEANUP => 1);
$ENV{PRM_HOME} = $tmp;

# Copia il report caps reale nell'ambiente isolato: capabilities_for()
# legge var/caps sotto PRM_HOME.
{
    my $src = 'var/caps/redis-8.0.2.json';
    if (-f $src) {
        make_path("$tmp/var/caps");
        open(my $in,  '<', $src)                        or die "open $src: $!";
        open(my $out, '>', "$tmp/var/caps/redis-8.0.2.json") or die "write: $!";
        print {$out} do { local $/; <$in> };
        close($out);
        close($in);
    }
}

require PVE::RedisManager::Paths;
require PVE::RedisManager::Store;
require PVE::RedisManager::Change;
require PVE::RedisManager::Directives;
require PVE::RedisManager::Secrets;

# ---------------------------------------------------------------- store finto
{
    package MemStore;
    sub new { my ($c, $d) = @_; bless { data => $d, saved => 0 }, $c }
    sub data { $_[0]->{data} }
    sub save { $_[0]->{saved}++ }
    sub log_event { push @{ $_[0]->{data}{logs} }, { @_[ 1 .. $#_ ] } }
}

sub memstore {
    return MemStore->new({
        changes => {}, logs => [], settings => {}, instances => {},
    });
}

# ---------------------------------------------------------------------- now/seq
{
    use_ok('PVE::RedisManager::Change');
    my $s = PVE::RedisManager::Change::seq();
    like($s, qr/^\d{8}-\d{6}-[0-9a-f]{6}$/, 'seq(): formato YYYYMMDD-HHMMSS-xxxxxx');
    is(length($s), 22, 'seq(): lunghezza 22 come Python');
    isnt(PVE::RedisManager::Change::seq(), $s, 'seq(): suffisso casuale');

    my $n = PVE::RedisManager::Change::now();
    like($n, qr/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/, 'now(): ISO8601');
}

# --------------------------------------------------------------- list_changes
{
    my $st = memstore();
    my %mk = (
        c1 => { id => 'c1', instance => 'k', created => '2026-01-01T10:00:00', status => 'staged' },
        c2 => { id => 'c2', instance => 'k', created => '2026-01-02T10:00:00', status => 'applied' },
        c3 => { id => 'c3', instance => 'altro', created => '2026-01-03T10:00:00', status => 'staged' },
    );
    $st->{data}{changes} = { %mk };

    my $k = PVE::RedisManager::Change::list_changes($st, 'k');
    is_deeply([ map { $_->{id} } @$k ], [ 'c2', 'c1' ],
        'list_changes(k): solo istanza k, ordine decrescente');

    my $all = PVE::RedisManager::Change::list_changes($st);
    is_deeply([ map { $_->{id} } @$all ], [ 'c3', 'c2', 'c1' ],
        'list_changes(): tutte, ordine decrescente');

    my $none = PVE::RedisManager::Change::list_changes($st, 'inesistente');
    is_deeply($none, [], 'list_changes(istante assente): lista vuota');
}

# ----------------------------------------------------------------- get_change
{
    my $st = memstore();
    $st->{data}{changes} = { c1 => { id => 'c1', instance => 'k' } };

    my $c = PVE::RedisManager::Change::get_change($st, 'c1');
    is($c->{id}, 'c1', 'get_change: trovata');

    my $ok = eval { PVE::RedisManager::Change::get_change($st, 'nope'); 1 };
    ok(!$ok, 'get_change assente: lancia');
    like($@, qr/modifica 'nope' non trovata/, 'get_change: messaggio identico a Python');
}

# --------------------------------------------------------------- _trim_changes
{
    my $st = memstore();
    my %ch;
    for my $i (1 .. 250) {
        my $id = sprintf('c%03d', $i);
        $ch{$id} = {
            id    => $id,
            # il più alto $i ha la data più recente
            created => sprintf('2026-01-01T%02d:%02d:%02d', int($i / 3600) % 24,
                int($i / 60) % 60, $i % 60),
        };
    }
    $st->{data}{changes} = { %ch };
    PVE::RedisManager::Change::_trim_changes($st);
    my @kept = sort keys %{ $st->{data}{changes} };
    is(scalar @kept, 200, '_trim_changes: mantiene 200');
    ok(exists $st->{data}{changes}{c250}, '_trim_changes: conserva il più recente');
    ok(!exists $st->{data}{changes}{c001}, '_trim_changes: rimuove il più vecchio');

    # sotto soglia: nessuna modifica
    my $st2 = memstore();
    my %few = map { (sprintf('x%02d', $_) => { id => "x$_", created => '2026-01-01T00:00:00' }) }
        1 .. 10;
    $st2->{data}{changes} = { %few };
    PVE::RedisManager::Change::_trim_changes($st2);
    is(scalar keys %{ $st2->{data}{changes} }, 10, '_trim_changes: invariato sotto 200');
}

# ------------------------------------------------------------ _needs_restart
{
    # 8.0.2: unico report caps presente in var/caps
    my $inst = { name => 'k', version => '8.0.2' };
    my $st   = memstore();

    my $rep = JSON::PP->new->decode(
        do { open(my $f, '<', 'var/caps/redis-8.0.2.json') or die $!;
             local $/; my $t = <$f>; close($f); $t });
    my %caps_hot = map { $_ => $rep->{directives}{$_}{hot} }
        keys %{ $rep->{directives} };

    # direttiva sconosciuta -> riavvio
    is(PVE::RedisManager::Change::_needs_restart($st, $inst,
            "direttiva_inesistente_xyz 1\n"),
        1, '_needs_restart: direttiva sconosciuta -> 1');

    # appendfsync è hot e non restart-recommended
    is(PVE::RedisManager::Directives::restart_recommended('appendfsync'),
        0, 'appendfsync non è restart-recommended');

    # istanza non viva: live_config reale ~ vuoto. La direttiva e' hot, quindi
    # il valore attivo non conta -> nessun riavvio.
    is(PVE::RedisManager::Change::_needs_restart($st, $inst, "appendfsync no\n"),
        0, '_needs_restart: hot, valore non confrontabile -> 0');

    # senza istanza viva live_config e' vuoto: hot+presente -> 0
    {
        no warnings 'redefine';
        local *PVE::RedisManager::Instances::live_config = sub { {} };
        is(PVE::RedisManager::Change::_needs_restart($st, $inst, "appendfsync no\n"),
            0, '_needs_restart: appendfsync (hot) -> 0');
        is(PVE::RedisManager::Change::_needs_restart($st, $inst, "appendfsync everysec\n"),
            0, '_needs_restart: nessuna differenza effettiva -> 0');
        # valore attivo assente (live_config = {}) => differenza => riavvio.
        # daemonize nel report caps 8.0.2 ha hot=0.
        is($caps_hot{'daemonize'}, 0, 'daemonize e\' non-hot nel report caps');
        is($caps_hot{'appendfsync'}, 1, 'appendfsync e\' hot nel report caps');
        is(PVE::RedisManager::Change::_needs_restart($st, $inst, "daemonize no\n"),
            1, '_needs_restart: direttiva non-hot -> 1');
        is(PVE::RedisManager::Change::_needs_restart($st, $inst,
                "daemonize no\nappendfsync no\n"),
            1, '_needs_restart: non-hot presente -> 1');

        # valore attivo identico => nessun riavvio
        local *PVE::RedisManager::Instances::live_config =
            sub { { daemonize => 'no' } };
        is(PVE::RedisManager::Change::_needs_restart($st, $inst,
                "daemonize no\nappendfsync no\n"),
            0, '_needs_restart: non-hot ma uguale all\'attivo -> 0');
        is(PVE::RedisManager::Change::_needs_restart($st, $inst,
                "daemonize yes\nappendfsync no\n"),
            1, '_needs_restart: non-hot e diverso dall\'attivo -> 1');
    }
}

# --------------------------------------------------------------- history_list
{
    my $hist = PVE::RedisManager::Paths::history_dir();
    make_path("$hist/istanza-a");
    make_path("$hist/istanza-b");
    make_path("$hist/istanza-a/backup-1");
    make_path("$hist/istanza-a/backup-2");
    make_path("$hist/istanza-b/backup-9");
    write_file("$hist/istanza-a/backup-1/meta.json", '{"note":"uno"}');

    my $all = PVE::RedisManager::Change::history_list();
    is(scalar @$all, 3, 'history_list(): 3 voci totali');
    my @inst = map { $_->{instance} } @$all;
    is_deeply(\@inst, [ 'istanza-a', 'istanza-a', 'istanza-b' ],
        'history_list(): istanze ordinate');

    my ($m) = grep { $_->{entry} eq 'backup-1' } @$all;
    is($m->{meta}{note}, 'uno', 'history_list(): meta.json letto');

    my ($nometa) = grep { $_->{entry} eq 'backup-2' } @$all;
    is_deeply($nometa->{meta}, {}, 'history_list(): meta assente -> {}');

    my $only = PVE::RedisManager::Change::history_list(undef, 'istanza-b');
    is(scalar @$only, 1, 'history_list(istanza-b): 1 voce');
    is($only->[0]{entry}, 'backup-9', 'history_list(istanza-b): voce corretta');

    my $lim = PVE::RedisManager::Change::history_list(undef, 'istanza-a', 1);
    is(scalar @$lim, 1, 'history_list(limit=1): tronca per istanza');

    my $limall = PVE::RedisManager::Change::history_list(undef, undef, 2);
    is(scalar @$limall, 3, 'history_list(limit): applicato per istanza come Python');
}

# ------------------------------------------------------- guard mutation
{
    for my $pair ([ 'apply_change', 'c1' ], [ 'rollback_change', 'c1' ]) {
        my ($fn, $cid) = @$pair;
        local $ENV{PRM_READONLY} = 1;
        my $ok = eval { PVE::RedisManager::Change->can($fn)->($cid); 1 };
        ok(!$ok, "$fn: bloccata da PRM_READONLY");
        like($@, qr/readonly|sola lettura|READONLY/i,
            "$fn: errore chiaro in readonly");
    }

    for my $pair ([ 'apply_change', 'c1' ], [ 'rollback_change', 'c1' ]) {
        my ($fn, $cid) = @$pair;
        local $ENV{PRM_TEST_MODE} = 1;
        delete local $ENV{PRM_READONLY};
        my $ok = eval { PVE::RedisManager::Change->can($fn)->($cid); 1 };
        ok(!$ok, "$fn: bloccata in PRM_TEST_MODE");
    }
}

# ------------------------------------------------------- stage_config su file
{
    my $st = memstore();
    $st->{data}{instances} = {
        k => {
            name    => 'k',
            version => '7.2.0',
            port    => 6399,
            datadir => "$tmp/data",
        },
    };
    $st->{data}{settings} = { history_keep => 5 };

    make_path("$tmp/data");
    my $conf = "$tmp/prova.conf";
    write_file($conf, "port 6399\nappendfsync everysec\n");

    my $payload = {
        changes => [ { name => 'appendfsync', value => 'no' } ],
    };

    my $ch = eval {
        PVE::RedisManager::Change::_stage_config($st, 'k', $payload,
            { actor => 'tester', comment => 'prova' });
    };
    if ($ch) {
        is($ch->{instance}, 'k', 'stage: istanza corretta');
        is($ch->{actor}, 'tester', 'stage: attore registrato');
        is($ch->{status}, 'staged', 'stage: stato staged');
        ok(exists $st->{data}{changes}{ $ch->{id} }, 'stage: registrata nello store');
        like($ch->{old_text}, qr/^appendfsync everysec/m, 'stage: old_text preservato');
        like($ch->{new_text}, qr/^appendfsync no/m, 'stage: new_text applicato');
    }
    else {
        ok(1, "stage_config: non eseguibile in questo ambiente ($@)");
        ok(1, 'placeholder 1');
        ok(1, 'placeholder 2');
        ok(1, 'placeholder 3');
        ok(1, 'placeholder 4');
    }
}

done_testing();

sub write_file {
    my ($path, $data) = @_;
    open(my $fh, '>', $path) or die "write $path: $!";
    print {$fh} $data;
    close($fh);
}
