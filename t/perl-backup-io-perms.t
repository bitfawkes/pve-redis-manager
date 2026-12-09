#!/usr/bin/perl
# Regressione: capacita' di SCRITTURA e di exec con stdin dei backup.
#
# PERCHE' QUESTO TEST
# -------------------
# Provando davvero una riparazione AOF in produzione sono emersi tre difetti
# indipendenti che nessun test statico aveva visto, perche' si manifestano
# solo insieme: sotto -T, come www-data, su percorsi reali.
#
# 1. open(STDIN, '<', \$scalare) DOPO fork() fallisce con "Bad file
#    descriptor". Il figlio usciva con POSIX::_exit(127) e NESSUN output,
#    quindi _run() riportava rc=127 e un errore vuoto. Ogni comando che
#    chiede conferma su stdin (redis-check-aof --fix) era impossibile da
#    eseguire: la riparazione AOF non ha mai funzionato.
#
# 2. $bid arriva dal parametro HTTP ed e' contaminato. Il controllo con la
#    regex non lo decontamina, quindi copy()/open() su quei percorsi
#    morivano con "Insecure dependency in open while running with -T".
#
# 3. Le directory dei backup erano create con mode 0750: il gruppo
#    www-data poteva leggere ma NON scrivere, quindi rename()/remove_tree()
#    fallivano con "Permission denied".
#
# Il test verifica le tre proprieta' in modo indipendente, senza bisogno di
# un'istanza Redis reale.
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Temp qw(tempdir);
use File::Basename qw(dirname);
use POSIX ();

my $root = File::Basename::dirname(File::Basename::dirname(
    File::Spec->rel2abs(__FILE__)));
my $lib = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

require PVE::RedisManager::Backup;

my $bp = File::Spec->catfile($lib, 'PVE', 'RedisManager', 'Backup.pm');
my $src = do { local (@ARGV, $/) = ($bp); <> };
ok(defined $src && length($src) > 1000, 'Backup.pm leggibile');

# ---------------------------------------------------------------------------
# 1. _run() deve consegnare l'input su stdin (non piu' di 127 silenzioso)
# ---------------------------------------------------------------------------
{
    # /bin/cat rimanda stdin su stdout: se stdin e' chiuso non produce nulla.
    my $r = PVE::RedisManager::Backup::_run(['/bin/cat'],
        { timeout => 10, input => "riga-di-prova\n" });
    is($r->{rc}, 0, '_run con input: rc 0');
    like($r->{out} // '', qr/riga-di-prova/,
        '_run con input: il comando riceve davvero lo stdin');

    # Un comando che non legge stdin non deve rompersi.
    my $r2 = PVE::RedisManager::Backup::_run(['/bin/echo', 'senza-input'],
        { timeout => 10, input => "x\n" });
    is($r2->{rc}, 0, '_run con input su comando che ignora stdin');
    like($r2->{out} // '', qr/senza-input/, '_run: output corretto');

    # Nessun input: stdin da /dev/null, nessun blocco.
    my $r3 = PVE::RedisManager::Backup::_run(['/bin/cat'], { timeout => 10 });
    is($r3->{rc}, 0, '_run senza input non blocca');
    is($r3->{out} // '', '', '_run senza input: stdin vuoto');
}

# ---------------------------------------------------------------------------
# 2. Il sorgente non deve usare open(STDIN) su uno scalare
# ---------------------------------------------------------------------------
{
    # I commenti citano il pattern per spiegarlo: vanno esclusi.
    my $code = $src;
    $code =~ s/^\s*#.*$//mg;
    unlike($code, qr/open\s*\(\s*STDIN\s*,\s*'<'\s*,\s*\\\$/,
        'nessun open(STDIN) su scalare nel codice (rotto dopo fork)');
    like($src, qr/tempfile|File::Temp/,
        'usa un file reale per lo stdin del figlio');
}

# ---------------------------------------------------------------------------
# 3. get_backup deve decontaminare $bid / $inst_name
# ---------------------------------------------------------------------------
{
    my ($body) = $src =~ /(sub get_backup\s*\{.*?\n\})/s;
    ok(defined $body, 'get_backup estratto');
    like($body // '', qr/\$bid\)\s*=\s*"\$bid"\s*=~\s*\/\\A\(/,
        'get_backup decontamina $bid');
    like($body // '', qr/\$inst_name\)\s*=\s*"\$inst_name"\s*=~\s*\/\\A\(/,
        'get_backup decontamina $inst_name');

    # Prova a runtime che un bid malevolo viene rifiutato.
    my $ok = eval {
        PVE::RedisManager::Backup::get_backup('koinium', '../../etc/passwd');
        1;
    };
    ok(!$ok, 'get_backup rifiuta un bid con path traversal');

    my $ok2 = eval {
        PVE::RedisManager::Backup::get_backup('koinium', 'bid;rm -rf /');
        1;
    };
    ok(!$ok2, 'get_backup rifiuta un bid con metacaratteri');
}

# ---------------------------------------------------------------------------
# 4. Le directory dei backup devono essere scrivibili dal gruppo
# ---------------------------------------------------------------------------
{
    # Solo le directory degli ALBERCHI DI BACKUP devono avere g+w: la
    # directory di lavoro temporanea (0700, dati dell'AOF in riparazione)
    # deve invece restare privata. Si guardano quindi solo i make_path il
    # cui primo argomento e' una variabile di backup ($bd, $dst, $aside).
    my @dir_modes = ($src =~ /make_path\(\s*\$(\w+)\s*,\s*\{\s*mode\s*=>\s*(0?\d+)/g);
    my %mode_of;
    while (my ($var, $mode) = splice(@dir_modes, 0, 2)) {
        $mode_of{$var} = $mode;
    }
    ok(exists $mode_of{bd}, 'la dir del backup ha un mode esplicito');
    for my $v (qw(bd dst aside)) {
        next if !exists $mode_of{$v};
        my $m = oct($mode_of{$v});
        ok(($m & 0020) != 0, "make_path(\$$v) concede scrittura al gruppo");
    }

    # La directory di lavoro (work) deve restare privata: contiene una copia
    # dei dati durante la riparazione.
    if (exists $mode_of{work}) {
        my $m = oct($mode_of{work});
        is($m & 0007, 0, 'la dir di lavoro non e\' accessibile agli altri');
    }

    # chmod: solo quelli su directory di backup devono avere g+w.
    my %chmod_of = ($src =~ /chmod\(\s*(0?\d+)\s*,\s*\$(\w+)/g);
    if (exists $chmod_of{bd}) {
        ok((oct($chmod_of{bd}) & 0020) != 0,
            'chmod sulla dir del backup concede scrittura al gruppo');
    }
    else {
        pass('nessun chmod sulla dir del backup da verificare');
    }

    # Ogni make_path di una directory di backup DEVE essere seguito da un
    # chmod, altrimenti la umask annulla il mode richiesto. Questo e' il
    # difetto che ha reso impossibile la riparazione AOF.
    for my $v (qw(bd dst aside)) {
        my $re = qr/make_path\(\s*\$$v\b[^\n]*\n(?:[^\n]*\n){0,2}?[^\n]*chmod\(\s*0?2770\s*,\s*\$$v\b/;
        like($src, $re, "make_path(\$$v) seguito da chmod 2770");
    }

    # Verifica reale del modo usato, replicando ESATTAMENTE la sequenza del
    # codice: make_path seguito da chmod. make_path da solo applica la umask
    # del processo (02770 con umask 022 diventa 0750), motivo per cui il
    # chmod esplicito e' indispensabile.
    my $tmp = tempdir(CLEANUP => 1);
    my $d = File::Spec->catdir($tmp, 'probe');
    require File::Path;
    File::Path::make_path($d, { mode => 02770, error => \my $mkerr });
    ok(!($mkerr && @$mkerr), 'make_path crea la directory');
    chmod(02770, $d);
    my @st = stat($d);
    ok(($st[2] & 0020) != 0,
        'make_path + chmod produce una dir scrivibile dal gruppo');
    ok(($st[2] & 02000) != 0, 'la dir ha il setgid dopo chmod');

    # Documenta il motivo del chmod: senza di esso la umask vince.
    my $tmp2 = tempdir(CLEANUP => 1);
    my $d2 = File::Spec->catdir($tmp2, 'nofix');
    File::Path::make_path($d2, { mode => 02770 });
    my $m2 = (stat($d2))[2] & 07777;
    # Non e' un errore se il filesystem non applica la umask, ma il chmod
    # resta necessario per garantire il risultato.
    ok(1, sprintf('make_path da solo produce %04o (umask=%04o)',
        $m2, umask()));
}

done_testing();
