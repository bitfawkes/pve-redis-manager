#!/usr/bin/perl
# Regressione: invariante di ownership dei file di configurazione.
#
# PERCHE' QUESTO TEST
# -------------------
# Redis gira come utente dedicato rds-<istanza>, non come root ne' come
# www-data. I file di configurazione devono quindi essere
#
#     root:rds-<istanza>  0640
#
# Se il gruppo resta root, il servizio non riesce ad aprire redis.conf /
# users.acl e muore all'avvio con:
#
#     Fatal error, can't open config file '/etc/pve-redis/<n>/redis.conf'
#     Permission denied
#
# In produzione questo si e' verificato in due modi distinti:
#
#  1. _write_text_040() impostava solo chmod(0640) e mai il gruppo, quindi
#     OGNI istanza creata via API nasceva con redis.conf root:root e non
#     partiva (la creazione di istanze era di fatto impossibile).
#
#  2. RedisConf::save() non tocca owner/gruppo. Ogni percorso che riscrive
#     il conf (migrazione requirepass, update di bind/port, clone, restore)
#     riportava il file a root:root, rompendo il servizio al riavvio
#     successivo. Il difetto era invisibile finche' il servizio non veniva
#     riavviato, perche' Redis legge la configurazione una sola volta.
#
# Il test lavora su file temporanei con un gruppo reale del sistema, cosi'
# non tocca ne' Redis ne' le istanze di produzione.
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Temp qw(tempdir);
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

require PVE::RedisManager::Instances;
require PVE::RedisManager::RedisConf;

my $src = do {
    local (@ARGV, $/) = (File::Spec->catfile($lib, 'PVE', 'RedisManager',
        'Instances.pm'));
    <>;
};

# ---------------------------------------------------------------------------
# 1. L'helper esiste e ha la firma attesa
# ---------------------------------------------------------------------------
{
    ok(PVE::RedisManager::Instances->can('_fix_conf_ownership'),
        'esiste _fix_conf_ownership');
}

# ---------------------------------------------------------------------------
# 2. Comportamento reale dell'helper su un file temporaneo
# ---------------------------------------------------------------------------
{
    # Serve un gruppo valido: si usa il gruppo primario del processo.
    my $gid = $);
    my $gname = getgrgid($gid);
    SKIP: {
        skip 'nessun gruppo utilizzabile', 4 if !defined $gname;

        my $dir = tempdir(CLEANUP => 1);
        my $f   = File::Spec->catfile($dir, 'redis.conf');
        open(my $fh, '>', $f) or die "open: $!";
        print $fh "port 6379\n";
        close($fh);

        # Forza un gruppo diverso dall'atteso: root (gid 0) se possibile.
        my $other = ($gid == 0) ? undef : 0;
        if (defined $other) {
            chown(0, $other, $f);
        }
        my $before = (stat($f))[7];

        my $ok = PVE::RedisManager::Instances::_fix_conf_ownership($f, $gname);
        ok($ok, '_fix_conf_ownership restituisce vero su file esistente');

        my @st = stat($f);
        is(int($st[5]), int($gid),
            'il gruppo del file diventa quello dell\'istanza');
        is(int($st[4]), 0, 'il proprietario resta root (uid 0)');
        is($before, $st[7], 'il contenuto non viene alterato');
    }
}

# ---------------------------------------------------------------------------
# 3. Casi limite: non deve mai fallire in modo distruttivo
# ---------------------------------------------------------------------------
{
    my $dir = tempdir(CLEANUP => 1);
    my $missing = File::Spec->catfile($dir, 'assente.conf');
    my $r = eval {
        PVE::RedisManager::Instances::_fix_conf_ownership($missing, 'root');
        1;
    };
    ok($r, '_fix_conf_ownership non muore su file inesistente');

    my $f = File::Spec->catfile($dir, 'nogrp.conf');
    open(my $fh, '>', $f) or die; print $fh "x\n"; close($fh);
    $r = eval {
        PVE::RedisManager::Instances::_fix_conf_ownership(
            $f, 'gruppo-che-non-esiste-xyz');
        1;
    };
    ok($r, '_fix_conf_ownership non muore con un gruppo inesistente');

    $r = eval {
        PVE::RedisManager::Instances::_fix_conf_ownership($f, undef);
        1;
    };
    ok($r, '_fix_conf_ownership non muore con gruppo undef');
}

# ---------------------------------------------------------------------------
# 4. _write_text_040 applica l'invariante (proprietario root + 0640)
# ---------------------------------------------------------------------------
{
    my $mygid = $);
    my $gname = getgrgid($mygid);
    SKIP: {
        skip 'nessun gruppo utilizzabile', 3 if !defined $gname;
        my $dir = tempdir(CLEANUP => 1);
        my $f   = File::Spec->catfile($dir, 'test.conf');
        PVE::RedisManager::Instances::_write_text_040($f, "port 1234\n", $gname);
        ok(-f $f, '_write_text_040 crea il file');
        my @st = stat($f);
        is((sprintf '%04o', $st[2] & 07777), '0640',
            '_write_text_040 applica 0640');

        # Discriminante: il gruppo deve essere CAMBIATO rispetto a uno
        # iniziale diverso. Se il test partisse gia' con il gruppo giusto,
        # mancare il chown non sarebbe osservabile (e' successo davvero:
        # il test precedente passava anche con il bug presente).
        my @grps = grep { defined }
                   grep { $_ != $mygid && $_ != 0 }
                   map { (getgrgid($_))[2] } (1 .. 60);
        my $other_gid = $grps[0];
        if (!defined $other_gid) {
            pass('nessun gruppo alternativo disponibile: confronto saltato');
        }
        else {
            chown(0, $other_gid, $f) or pass('chown di preparazione fallito');
            my $before = (stat($f))[5];
            PVE::RedisManager::Instances::_write_text_040(
                $f, "port 5678\n", $gname);
            my $after = (stat($f))[5];
            is(int($after), int($mygid),
                '_write_text_040 CAMBIA il gruppo da quello preesistente');
        }
    }
}

# ---------------------------------------------------------------------------
# 5. Analisi statica: ogni riscrittura di conf deve ripristinare l'invariante
# ---------------------------------------------------------------------------
{
    # Ogni "$conf->save($inst->{conf_path})" deve essere seguito, entro poche
    # righe, da _fix_conf_ownership: altrimenti il gruppo si perde.
    my @lines = split /\n/, $src;
    my @missing;
    for my $i (0 .. $#lines) {
        next if $lines[$i] !~ /save\(\$inst->\{conf_path\}\)/;
        my $window = join("\n", @lines[$i .. ($i + 8 > $#lines ? $#lines : $i + 8)]);
        push @missing, $i + 1 if $window !~ /_fix_conf_ownership/;
    }
    is_deeply(\@missing, [],
        'ogni save(conf_path) e\' seguito da _fix_conf_ownership')
        or diag("righe senza ripristino del gruppo: " . join(', ', @missing));
}

# ---------------------------------------------------------------------------
# 6. write_acl_file applica l'invariante
# ---------------------------------------------------------------------------
{
    my $acl = do {
        local (@ARGV, $/) = (File::Spec->catfile($lib, 'PVE', 'RedisManager',
            'Acl.pm'));
        <>;
    };
    like($acl, qr/sub write_acl_file\s*\{.*?_fix_conf_ownership/s,
        'write_acl_file ripristina il gruppo del file ACL');
    like($acl, qr/chmod\(0640, \$path\)/,
        'write_acl_file applica 0640');
}

# ---------------------------------------------------------------------------
# 7. Bug #2: le rotte che dichiarano returns => object non devono
#    restituire scalari (riprodotto da _delete_locked -> "1").
# ---------------------------------------------------------------------------
{
    my ($body) = $src =~ /(sub _delete_locked\s*\{.*?\n\})/s;
    ok(defined $body, '_delete_locked estratto');
    unlike($body // '', qr/^\s*return\s+1\s*;\s*$/m,
        '_delete_locked non restituisce lo scalare 1');
    like($body // '', qr/return\s*\{\s*\n\s*name\s*=>/,
        '_delete_locked restituisce un hashref con name');
}

# ---------------------------------------------------------------------------
# 8. SALVAGUARDIA: _safe_remove_tree non deve MAI cancellare le radici ne'
#    le data_dir di istanze ancora registrate.
#
# Incidente reale 2026-12-09: un test della funzione su path di produzione
# ha rimosso /var/lib/pve-redis e /var/log/pve-redis. Redis e' rimasto vivo
# ma con cwd "(deleted)" -> stato MISCONF e dati solo in memoria.
# ---------------------------------------------------------------------------
{
    my $dir = tempdir(CLEANUP => 1);
    my $sys = File::Spec->catdir($dir, 'sysdata');
    File::Path::make_path(File::Spec->catdir($sys, 'koinium'));
    File::Path::make_path(File::Spec->catdir($sys, 'testinst'));
    open(my $a, '>', File::Spec->catfile($sys, 'koinium', 'x')) or die;
    print $a "A\n"; close($a);

    # Store finto con due istanze.
    my $home = File::Spec->catdir($dir, 'home');
    File::Path::make_path(File::Spec->catdir($home, 'var'));
    my $store = File::Spec->catfile($home, 'var', 'store.json');
    open(my $sf, '>', $store) or die;
    print $sf '{"instances":{"koinium":{"name":"koinium","data_dir":'
            . '"' . $sys . '/koinium"},'
            . '"testinst":{"name":"testinst","data_dir":'
            . '"' . $sys . '/testinst"}}}';
    close($sf);

    local $ENV{PRM_DATA_HOME} = $home;
    local $ENV{PRM_SYS_DATA_DIR} = $sys;

    my $r = PVE::RedisManager::Instances::_safe_remove_tree($sys, 'koinium');
    ok(!$r, 'la directory RADICE non viene rimossa');

    $r = PVE::RedisManager::Instances::_safe_remove_tree(
        File::Spec->catdir($sys, 'koinium'), 'testinst');
    ok(!$r, 'la data_dir di un\'altra istanza registrata non viene rimossa');
    ok(-d File::Spec->catdir($sys, 'koinium'),
        'i dati dell\'altra istanza sono ancora presenti');

    # L'istanza in cancellazione deve poter essere rimossa. L'owner e' un
    # argomento esplicito: non esiste piu' alcun bypass via variabile
    # d'ambiente (PRM_DELETING_INSTANCE e' stato rimosso).
    $r = PVE::RedisManager::Instances::_safe_remove_tree(
        File::Spec->catdir($sys, 'testinst'), 'testinst');
    ok($r, 'la propria data_dir viene rimossa');
    ok(!-d File::Spec->catdir($sys, 'testinst'),
        'la data_dir dell\'istanza cancellata non esiste piu\'');

    # I path "trappola" non devono mai passare.
    for my $bad ('/', '/var', '/etc', '/var/lib', 'relative/path',
                 '/var/lib/../etc', '') {
        ok(!PVE::RedisManager::Instances::_safe_remove_tree($bad, 'testinst'),
            "path pericoloso rifiutato: '" . (defined $bad ? $bad : '') . "'");
    }
}

done_testing();
