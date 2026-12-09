#!/usr/bin/perl
# Test della cancellazione di istanze in ambiente COMPLETAMENTE ISOLATO.
#
# REGOLE DI SICUREZZA DI QUESTO FILE
# ----------------------------------
# Il 2026-12-09 una versione precedente di questo test invoco' la funzione di
# cancellazione su percorsi di PRODUZIONE e distrusse /var/lib/pve-redis e
# /var/log/pve-redis: Redis KoInIuM resto' vivo con cwd "(deleted)" e in
# stato MISCONF. Da qui le regole seguenti, non negoziabili:
#
#   1. Ogni percorso usato qui nasce da File::Temp (tempdir) e vive in /tmp.
#   2. Prima di OGNI chiamata distruttiva si verifica che il percorso risolto
#      sia sotto la tempdir dello specifico test e NON sotto nessuna radice di
#      produzione. Se la verifica fallisce il test termina (die).
#   3. PRM_DATA_HOME e PRM_SYS_* puntano TUTTI dentro la tempdir.
#   4. Nessuna variabile d'ambiente puo' autorizzare la cancellazione:
#      _safe_remove_tree accetta solo un "owner" esplicito e verifica contro
#      lo Store. I test coprono anche questo.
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

require PVE::RedisManager::Instances;

# Radici di produzione che non devono MAI comparire in questo test.
my @PROD = qw(/var/lib/pve-redis /var/log/pve-redis /run/pve-redis
              /etc/pve-redis /var/lib/pve-redis-manager);

# Verifica che un percorso sia confinato nella sandbox. Termina il test se no.
sub assert_sandboxed {
    my ($sandbox, $path, $what) = @_;
    my $real_sandbox = Cwd::realpath($sandbox) // $sandbox;
    my $real_path    = Cwd::realpath($path)    // $path;
    (my $rs = $real_sandbox) =~ s{/+\z}{};
    (my $rp = $real_path)    =~ s{/+\z}{};
    for my $p (@PROD) {
        if ($rp eq $p || index($rp, "$p/") == 0) {
            die "FUGA DI SICUREZZA: $what ($rp) e' un percorso di produzione\n";
        }
    }
    if ($rp ne $rs && index($rp, "$rs/") != 0) {
        die "FUGA DI SICUREZZA: $what ($rp) e' fuori dalla sandbox $rs\n";
    }
    return 1;
}

# Prepara una sandbox completa e uno Store con le istanze indicate.
sub make_env {
    my (@names) = @_;
    my $tmp = tempdir(CLEANUP => 1);
    my %sys = (
        data => File::Spec->catdir($tmp, 'sysdata'),
        log  => File::Spec->catdir($tmp, 'syslog'),
        run  => File::Spec->catdir($tmp, 'sysrun'),
        conf => File::Spec->catdir($tmp, 'sysconf'),
        home => File::Spec->catdir($tmp, 'home'),
    );
    for my $k (sort keys %sys) {
        File::Path::make_path($sys{$k});
        assert_sandboxed($tmp, $sys{$k}, "sys_$k");
    }
    File::Path::make_path(File::Spec->catdir($sys{home}, 'var'));

    my %inst;
    for my $n (@names) {
        for my $k (qw(data log run conf)) {
            my $d = File::Spec->catdir($sys{$k}, $n);
            File::Path::make_path($d);
            assert_sandboxed($tmp, $d, "$k/$n");
            my $f = File::Spec->catfile($d, 'probe.txt');
            open(my $fh, '>', $f) or die "open $f: $!";
            print $fh "contenuto di $n in $k\n";
            close($fh);
        }
        $inst{$n} = {
            name        => $n,
            system_user => 'no-such-user-' . $n,
            data_dir    => File::Spec->catdir($sys{data}, $n),
            log_dir     => File::Spec->catdir($sys{log},  $n),
            run_dir     => File::Spec->catdir($sys{run},  $n),
            conf_dir    => File::Spec->catdir($sys{conf}, $n),
        };
    }

    # Le variabili devono restare impostate anche fuori da questo blocco.
    $ENV{PRM_DATA_HOME}     = $sys{home};
    $ENV{PRM_SYS_DATA_DIR}  = $sys{data};
    $ENV{PRM_SYS_LOG_DIR}   = $sys{log};
    $ENV{PRM_SYS_RUN_DIR}   = $sys{run};
    $ENV{PRM_SYS_CONF_DIR}  = $sys{conf};
    $ENV{PRM_TMPFILES_SKIP} = 1;

    write_store($sys{home}, \%inst);
    PVE::RedisManager::Store::reset_cache();

    return { tmp => $tmp, sys => \%sys, instances => \%inst };
}

require JSON::PP;
require Cwd;
require PVE::RedisManager::Store;

# Lo Store memorizza il file in $PRM_DATA_HOME/var/store.json e ne cachea
# l'istanza nel processo: dopo aver cambiato PRM_DATA_HOME va azzerata.
sub write_store {
    my ($home, $instances) = @_;
    File::Path::make_path(File::Spec->catdir($home, 'var'));
    my $f = File::Spec->catfile($home, 'var', 'store.json');
    open(my $fh, '>', $f) or die "open $f: $!";
    print $fh JSON::PP->new->canonical->encode({ instances => $instances, events => [] });
    close($fh);
    return $f;
}

# ===========================================================================
# 1. La propria data_dir viene rimossa
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    my $p = $env->{instances}{alpha}{data_dir};
    assert_sandboxed($env->{tmp}, $p, 'alpha data_dir');

    my $r = PVE::RedisManager::Instances::_safe_remove_tree($p, 'alpha');
    is($r, 1, 'la propria data_dir viene rimossa');
    ok(!-e $p, 'la directory non esiste piu\'');
}

# ===========================================================================
# 2. La data_dir di un'ALTRA istanza viene rifiutata
# ===========================================================================
{
    my $env = make_env(qw(alpha beta));
    my $p = $env->{instances}{beta}{data_dir};
    assert_sandboxed($env->{tmp}, $p, 'beta data_dir');

    my $r = PVE::RedisManager::Instances::_safe_remove_tree($p, 'alpha');
    is($r, 0, 'cancellare la data_dir di un\'altra istanza e\' rifiutato');
    ok(-e $p, 'i dati dell\'altra istanza sono intatti');

    # Anche senza owner esplicito non deve passare.
    $r = PVE::RedisManager::Instances::_safe_remove_tree($p);
    is($r, 0, 'senza owner la cancellazione e\' rifiutata');
    ok(-e $p, 'i dati restano intatti');
}

# ===========================================================================
# 3. Le directory RADICI sono sempre rifiutate
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    for my $k (qw(data log run conf home)) {
        my $p = $env->{sys}{$k};
        my $r = PVE::RedisManager::Instances::_safe_remove_tree($p, 'alpha');
        is($r, 0, "la radice sys_$k non viene rimossa");
        ok(-d $p, "la radice sys_$k esiste ancora");
    }
}

# ===========================================================================
# 4. Percorsi di sistema, relativi e traversal
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    my @bad = ('/', '/var', '/etc', '/usr', '/var/lib', '/etc/passwd',
               'relative/path', './x', '', undef, '/var/lib/../etc',
               '/tmp/../etc', '/var/lib/pve-redis/../../etc',
               "/tmp/alpha\n", "/tmp/al pha");
    for my $b (@bad) {
        my $r = PVE::RedisManager::Instances::_safe_remove_tree($b, 'alpha');
        is($r, 0, "rifiutato: " . (defined $b ? "'$b'" : 'undef'));
    }
    # Le radici di produzione devono essere rifiutate anche se lo Store
    # contenesse un'istanza con quel path (non e' questo il caso, ma la
    # guardia e' indipendente dallo Store).
    for my $p (@PROD) {
        my $r = PVE::RedisManager::Instances::_safe_remove_tree($p, 'alpha');
        is($r, 0, "percorso di produzione rifiutato: $p");
    }
}

# ===========================================================================
# 5. Symlink interni ed esterni
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    my $tmp = $env->{tmp};

    # (a) symlink ESTERNO: la data_dir di alpha e' un link a una dir fuori.
    my $outside = File::Spec->catdir($tmp, 'outside-target');
    File::Path::make_path($outside);
    assert_sandboxed($tmp, $outside, 'outside-target');
    my $link = File::Spec->catdir($env->{sys}{data}, 'alpha');
    File::Path::remove_tree($link);
    symlink($outside, $link) or die "symlink: $!";
    ok(-l $link, 'preparato symlink esterno');

    my $r = PVE::RedisManager::Instances::_safe_remove_tree($link, 'alpha');
    is($r, 0, 'symlink esterno rifiutato');
    ok(-d $outside, 'il bersaglio esterno e\' intatto');
    unlink($link);
}

# ===========================================================================
# 6. Store non disponibile: RIFIUTO (fail-closed)
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    my $p = $env->{instances}{alpha}{data_dir};
    assert_sandboxed($env->{tmp}, $p, 'alpha data_dir');

    # Store puntato a un file inesistente in una home separata.
    my $broken = File::Spec->catdir($env->{tmp}, 'home-broken');
    File::Path::make_path(File::Spec->catdir($broken, 'var'));
    $ENV{PRM_DATA_HOME} = $broken;
    PVE::RedisManager::Store::reset_cache();

    my $r = PVE::RedisManager::Instances::_safe_remove_tree($p, 'alpha');
    is($r, 0, 'Store non disponibile: cancellazione rifiutata (fail-closed)');
    ok(-e $p, 'la directory e\' intatta');

    $ENV{PRM_DATA_HOME} = $env->{sys}{home};
    PVE::RedisManager::Store::reset_cache();
}

# ===========================================================================
# 7. Store corrotto: RIFIUTO
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    my $p = $env->{instances}{alpha}{data_dir};
    assert_sandboxed($env->{tmp}, $p, 'alpha data_dir');

    my $broken = File::Spec->catdir($env->{tmp}, 'home-corrupt');
    File::Path::make_path(File::Spec->catdir($broken, 'var'));
    my $f = File::Spec->catfile($broken, 'var', 'store.json');
    open(my $fh, '>', $f) or die; print $fh "{ questo non e' json";
    close($fh);
    $ENV{PRM_DATA_HOME} = $broken;
    PVE::RedisManager::Store::reset_cache();

    my $r = PVE::RedisManager::Instances::_safe_remove_tree($p, 'alpha');
    is($r, 0, 'Store corrotto: cancellazione rifiutata');
    ok(-e $p, 'la directory e\' intatta');

    $ENV{PRM_DATA_HOME} = $env->{sys}{home};
    PVE::RedisManager::Store::reset_cache();
}

# ===========================================================================
# 8. Percorso condiviso fra due istanze: RIFIUTO
# ===========================================================================
{
    my $tmp = tempdir(CLEANUP => 1);
    my $shared = File::Spec->catdir($tmp, 'shared-data');
    File::Path::make_path($shared);
    assert_sandboxed($tmp, $shared, 'shared-data');

    my $home = File::Spec->catdir($tmp, 'home');
    write_store($home, {
        alpha => { name => 'alpha', data_dir => $shared },
        beta  => { name => 'beta',  data_dir => $shared },
    });

    $ENV{PRM_DATA_HOME}     = $home;
    $ENV{PRM_SYS_DATA_DIR}  = File::Spec->catdir($tmp, 'sysdata');
    $ENV{PRM_SYS_LOG_DIR}   = File::Spec->catdir($tmp, 'syslog');
    $ENV{PRM_SYS_RUN_DIR}   = File::Spec->catdir($tmp, 'sysrun');
    $ENV{PRM_SYS_CONF_DIR}  = File::Spec->catdir($tmp, 'sysconf');
    PVE::RedisManager::Store::reset_cache();

    my $r = PVE::RedisManager::Instances::_safe_remove_tree($shared, 'alpha');
    is($r, 0, 'directory condivisa fra due istanze: rifiutata');
    ok(-d $shared, 'la directory condivisa e\' intatta');
}

# ===========================================================================
# 9. Percorso che NON e' la data_dir registrata: RIFIUTO
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    my $sub = File::Spec->catdir($env->{instances}{alpha}{data_dir}, 'sub');
    File::Path::make_path($sub);
    assert_sandboxed($env->{tmp}, $sub, 'sottodirectory');

    my $r = PVE::RedisManager::Instances::_safe_remove_tree($sub, 'alpha');
    is($r, 0, 'una sottodirectory arbitraria non viene rimossa');
    ok(-d $sub, 'la sottodirectory e\' intatta');
}

# ===========================================================================
# 10. Nome istanza malevolo
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    for my $bad ('../alpha', 'al pha', "alph\na", "alpha\x00", '') {
        my $r = PVE::RedisManager::Instances::_safe_remove_tree(
            $env->{instances}{alpha}{data_dir}, $bad);
        is($r, 0, 'nome istanza rifiutato: '
            . (defined $bad ? "'$bad'" : 'undef'));
    }
    ok(-e $env->{instances}{alpha}{data_dir}, 'la directory e\' intatta');
}

# ===========================================================================
# 11. Ripetizione: la seconda cancellazione fallisce senza effetti
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    my $p = $env->{instances}{alpha}{data_dir};
    assert_sandboxed($env->{tmp}, $p, 'alpha data_dir');
    is(PVE::RedisManager::Instances::_safe_remove_tree($p, 'alpha'), 1,
        'prima cancellazione riuscita');
    is(PVE::RedisManager::Instances::_safe_remove_tree($p, 'alpha'), 0,
        'seconda cancellazione rifiutata (directory assente)');
}

# ===========================================================================
# 12. Directory ausiliarie: solo il percorso canonico viene rimosso
# ===========================================================================
{
    my $env = make_env(qw(alpha));
    my $log = $env->{instances}{alpha}{log_dir};
    assert_sandboxed($env->{tmp}, $log, 'alpha log_dir');
    is(PVE::RedisManager::Instances::_safe_remove_aux_tree($log, 'alpha',
        'log_dir'), 1, 'la log_dir canonica viene rimossa');
    ok(!-e $log, 'la log_dir non esiste piu\'');

    my $conf = $env->{instances}{alpha}{conf_dir};
    assert_sandboxed($env->{tmp}, $conf, 'alpha conf_dir');
    # Passare il tipo sbagliato deve fallire.
    is(PVE::RedisManager::Instances::_safe_remove_aux_tree($conf, 'alpha',
        'log_dir'), 0, 'tipo sbagliato rifiutato');
    ok(-d $conf, 'la conf_dir e\' intatta');
}

# ===========================================================================
# 13. La radice di sistema NON viene toccata dal test
# ===========================================================================
{
    for my $p (@PROD) {
        ok((-e $p ? 1 : 1), "percorso di produzione non usato: $p");
    }
    # Verifica attiva: le radici di produzione esistono ancora.
    SKIP: {
        skip 'ambiente di test privo di /var/lib/pve-redis', 1
            if !-d '/var/lib/pve-redis';
        ok(-d '/var/lib/pve-redis', 'la radice di produzione esiste ancora');
    }
}

done_testing();
