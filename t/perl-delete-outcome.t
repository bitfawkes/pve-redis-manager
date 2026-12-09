#!/usr/bin/perl
# Cancellazione di un'istanza: esito completo vs parziale.
#
# Difetto riprodotto prima della correzione: se una directory ausiliaria non
# poteva essere rimossa (permessi, percorso occupato), la risposta riportava
# comunque removed => true. Il frontend chiamava .then() e mostrava successo,
# lasciando directory orfane senza alcun avviso.
#
# SICUREZZA: tutto avviene in una tempdir; PRM_DATA_HOME e PRM_SYS_* sono
# ridefiniti e ogni percorso e' verificato come confinato prima dell'uso.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Path ();
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

require JSON::PP;
require Cwd;
require PVE::RedisManager::Instances;
require PVE::RedisManager::Store;

my @PROD = qw(/var/lib/pve-redis /var/log/pve-redis /run/pve-redis
              /etc/pve-redis /var/lib/pve-redis-manager);

sub assert_sandboxed {
    my ($sandbox, $path, $what) = @_;
    my $rs = Cwd::realpath($sandbox) // $sandbox;
    my $rp = Cwd::realpath($path)    // $path;
    $rs =~ s{/+\z}{}; $rp =~ s{/+\z}{};
    for my $p (@PROD) {
        die "FUGA DI SICUREZZA: $what ($rp) e' un percorso di produzione\n"
            if $rp eq $p || index($rp, "$p/") == 0;
    }
    die "FUGA DI SICUREZZA: $what ($rp) fuori dalla sandbox $rs\n"
        if $rp ne $rs && index($rp, "$rs/") != 0;
    return 1;
}

# Prepara sandbox + store con una sola istanza.
sub make_env {
    my ($name) = @_;
    my $tmp = tempdir(CLEANUP => 1);
    my %sys = (
        data => File::Spec->catdir($tmp, 'sysdata'),
        log  => File::Spec->catdir($tmp, 'syslog'),
        run  => File::Spec->catdir($tmp, 'sysrun'),
        conf => File::Spec->catdir($tmp, 'sysconf'),
    );
    for my $k (sort keys %sys) {
        File::Path::make_path($sys{$k});
        assert_sandboxed($tmp, $sys{$k}, "sys_$k");
    }
    my $home = File::Spec->catdir($tmp, 'home');
    File::Path::make_path(File::Spec->catdir($home, 'var'));

    my %dirs;
    for my $k (qw(data log run conf)) {
        $dirs{$k} = File::Spec->catdir($sys{$k}, $name);
        File::Path::make_path($dirs{$k});
        assert_sandboxed($tmp, $dirs{$k}, "$k/$name");
        my $f = File::Spec->catfile($dirs{$k}, 'probe.txt');
        open(my $fh, '>', $f) or die "open $f: $!";
        print $fh "x\n";
        close($fh);
    }

    my $inst = {
        name        => $name,
        system_user => 'no-such-user-' . $name,
        data_dir    => $dirs{data},
        log_dir     => $dirs{log},
        run_dir     => $dirs{run},
        conf_dir    => $dirs{conf},
    };
    my $sf = File::Spec->catfile($home, 'var', 'store.json');
    open(my $sfh, '>', $sf) or die "open $sf: $!";
    print $sfh JSON::PP->new->canonical->encode({
        instances => { $name => $inst }, events => [],
    });
    close($sfh);

    $ENV{PRM_DATA_HOME}     = $home;
    $ENV{PRM_SYS_DATA_DIR}  = $sys{data};
    $ENV{PRM_SYS_LOG_DIR}   = $sys{log};
    $ENV{PRM_SYS_RUN_DIR}   = $sys{run};
    $ENV{PRM_SYS_CONF_DIR}  = $sys{conf};
    $ENV{PRM_TMPFILES_SKIP} = 1;
    PVE::RedisManager::Store::reset_cache();

    return { tmp => $tmp, sys => \%sys, home => $home, dirs => \%dirs };
}

sub load_store { PVE::RedisManager::Store::reset_cache();
                 return PVE::RedisManager::Store::get_store(); }

# ===========================================================================
# 1. Cancellazione pulita: removed e complete veri, nessun residuo
# ===========================================================================
{
    my $env = make_env('alpha');
    my $st  = load_store();
    my $r = PVE::RedisManager::Instances::delete_instance($st, 'alpha', 0);

    is(ref $r, 'HASH', 'delete_instance restituisce un hashref');
    ok($r->{deleted}, 'deleted vero');
    ok($r->{removed}, 'removed vero quando non resta nulla');
    ok($r->{complete}, 'complete vero');
    is_deeply($r->{cleanup_failures}, [], 'nessun fallimento di pulizia');

    for my $k (qw(data log run conf)) {
        my $p = $env->{dirs}{$k};
        ok(!-e $p, "la directory $k e' stata rimossa");
    }
}

# ===========================================================================
# 2. Cancellazione parziale: removed e complete FALSI, fallimenti elencati
# ===========================================================================
{
    my $env = make_env('beta');
    my $st  = load_store();

    # Il test gira come root, che ignora i permessi: un chmod non basta a
    # provocare un fallimento. Si sostituisce la log_dir con un FILE, cosi'
    # _safe_remove_aux_tree la rifiuta ("non e' una directory") in modo
    # deterministico e indipendente dai privilegi.
    my $log = $env->{dirs}{log};
    assert_sandboxed($env->{tmp}, $log, 'log_dir');
    File::Path::remove_tree($log);
    open(my $fh, '>', $log) or die "open $log: $!";
    print $fh "non sono una directory\n";
    close($fh);
    ok(-f $log && !-d $log, 'preparato: log_dir sostituita da un file');

    my $r = PVE::RedisManager::Instances::delete_instance($st, 'beta', 0);

    is(ref $r, 'HASH', 'risposta ancora un hashref');
    ok($r->{deleted}, 'l\'istanza e\' comunque rimossa dallo Store');
    ok(!$r->{removed}, 'removed FALSO quando un percorso non e\' stato rimosso');
    ok(!$r->{complete}, 'complete FALSO quando un percorso non e\' stato rimosso');
    ok(scalar(@{ $r->{cleanup_failures} }) > 0,
        'i percorsi non rimossi sono elencati in cleanup_failures')
        or diag(explain($r->{cleanup_failures}));
    is($r->{cleanup_failures}[0], "log_dir: $log",
        'il fallimento riporta il percorso esatto');
    ok(-f $log, 'il file che ha bloccato la pulizia e\' ancora li\' (nessuna cancellazione forzata)');
}

# ===========================================================================
# 3. keep_data: i dati restano e NON e' un fallimento
# ===========================================================================
{
    my $env = make_env('gamma');
    my $st  = load_store();
    my $r = PVE::RedisManager::Instances::delete_instance($st, 'gamma', 1);

    ok($r->{deleted}, 'deleted vero con keep_data');
    ok($r->{keep_data}, 'keep_data riportato vero');
    ok($r->{removed}, 'removed vero: conservare i dati e\' una scelta, non un errore');
    is_deeply($r->{cleanup_failures}, [],
        'nessun fallimento dichiarato quando i dati vanno conservati');
    ok(-d $env->{dirs}{data}, 'la data_dir e\' ancora presente');
}

done_testing();
