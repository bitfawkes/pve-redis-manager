#!/usr/bin/perl
# Regressione: compatibilita' con il taint mode di pveproxy.
#
# PERCHE' QUESTO TEST
# -------------------
# pveproxy esegue l'API in-process con -T (taint mode) e i cui worker girano
# come www-data. Due classi di errore si sono verificate realmente in
# produzione e hanno rotto la WebGUI in modo silenzioso:
#
# 1. Layer :encoding sugli open.
#    Il layer esegue a runtime un 'require' che sotto taint fallisce con
#      Insecure dependency in require while running with -T switch
#    Effetto: dentro pveproxy OGNI lettura di redis.conf falliva, quindi
#    requirepass non veniva letto, redis-cli partiva senza AUTH, INFO
#    rispondeva "NOAUTH" e TUTTI i campi live (uptime, clients, chiavi,
#    memoria) arrivavano a null nella WebGUI. Da shell (senza -T) tutto
#    funzionava: per questo il difetto era invisibile ai test manuali.
#
# 2. exec con argomenti contaminati (coperto da t/perl-api2-bootstrap.t).
#
# Questo test verifica il punto 1 eseguendo VERO I/O dentro un processo -T.
use strict;
use warnings;
use Test::More;

# ---------------------------------------------------------------------------
# 1. Nessun layer :encoding nel codice (solo nei commenti)
# ---------------------------------------------------------------------------
my @moduli = qw(RedisConf Instances Store Backup Caps Change Diff Directives
                FWStatus Health Lock Metrics Paths Profiles Secrets Updates
                Validate Workloads Acl Auth);
for my $m (@moduli) {
    my $path = "src/PVE/RedisManager/$m.pm";
    next if !-f $path;
    my $src = do { local (@ARGV, $/) = ($path); <> };
    my @colpevoli;
    my $n = 0;
    for my $line (split /\n/, $src) {
        $n++;
        next if $line =~ m{^\s*#};          # commento
        push @colpevoli, "$n: $line" if $line =~ /:encoding/;
    }
    is(scalar(@colpevoli), 0,
       "$m.pm: nessun layer :encoding attivo")
        or diag(join("\n", @colpevoli));
}

# ---------------------------------------------------------------------------
# 2. Lettura e scrittura reali sotto -T
# ---------------------------------------------------------------------------
require File::Temp;
# UNLINK=>0: il file deve sopravvivere alla close(), perche' viene letto da
# un processo figlio. Con UNLINK=>1 verrebbe rimosso alla chiusura e il figlio
# non troverebbe nulla (era esattamente l'errore del test).
my ($fh, $tmp) = File::Temp::tempfile('prm-taint-XXXXXX', TMPDIR => 1,
                                      UNLINK => 0);
print {$fh} "port 6400\nmaxmemory 1gb\nappendonly yes\n";
close($fh);

# Lo script viene passato come argomento: nessuna interpolazione della shell.
my $script = <<'PERL';
use strict;
use warnings;
use File::Spec;
use PVE::RedisManager::RedisConf;
my $path = shift @ARGV;
my $c = eval { PVE::RedisManager::RedisConf->load($path) };
if (!$c) { print "LOAD=FAIL\nERR=$@\n"; exit 0 }
print "LOAD=OK\n";
for my $k (qw(port maxmemory appendonly)) {
    my $v = $c->get($k);
    print "$k=", (defined $v ? $v : 'UNDEF'), "\n";
}
my $out = File::Spec->catfile(File::Spec->tmpdir, "prm-taint-out-$$.conf");
my $saved = eval { $c->save($out); 1 };
print "SAVE=", ($saved ? 'OK' : 'FAIL'), "\n";
if ($saved) {
    open(my $r, '<', $out) or do { print "RILEGGI=FAIL\n"; exit 0 };
    local $/ = undef;
    my $t = <$r>;
    close($r);
    print "RILEGGI=", (defined $t && $t =~ /maxmemory 1gb/ ? 'OK' : 'FAIL'), "\n";
    unlink($out);
}
PERL

# Lo script contiene apici singoli: passarlo con -e dentro qx{} romperebbe il
# quoting della shell. Si scrive su file e si esegue quello.
my ($sfh, $spath) = File::Temp::tempfile('prm-taint-script-XXXXXX',
                                         TMPDIR => 1, UNLINK => 0);
print {$sfh} $script;
close($sfh);
my $out = qx{perl -T -I src '$spath' '$tmp' 2>&1};
unlink($spath);
unlink($tmp);
like($out, qr/LOAD=OK/, 'load() funziona sotto -T') or diag($out);
like($out, qr/^port=6400$/m, 'port letto correttamente');
like($out, qr/^maxmemory=1gb$/m, 'maxmemory letto correttamente');
unlike($out, qr/Insecure dependency/, 'nessun errore di taint');
like($out, qr/SAVE=OK/, 'save() funziona sotto -T') or diag($out);
like($out, qr/RILEGGI=OK/, 'il file riscritto e\' corretto') or diag($out);

# ---------------------------------------------------------------------------
# 3. Il percorso reale: config di un'istanza, come la legge la API
# ---------------------------------------------------------------------------
SKIP: {
    my $real = '/etc/pve-redis/koinium/redis.conf';
    skip 'config di koinium non presente', 2 if !-f $real;

    # Script in un file: evita qualunque interpolazione della shell/qx.
    my ($sh, $shpath) = File::Temp::tempfile('prm-taint-pw-XXXXXX',
                                             TMPDIR => 1, UNLINK => 0);
    print {$sh} <<'SCRIPT';
use strict; use warnings;
use PVE::RedisManager::Instances;
use PVE::RedisManager::Store;
my $s = eval { PVE::RedisManager::Store->new() };
if (!$s) { print "STORE=FAIL\n"; exit 0 }
my $i = PVE::RedisManager::Instances::get_instance($s, 'koinium');
my $pw = PVE::RedisManager::Instances::instance_password($i);
print "PW=", (defined $pw ? 'LETTA' : 'UNDEF'), "\n";
SCRIPT
    close($sh);
    my $o2 = qx{perl -T -I src '$shpath' 2>&1};
    like($o2, qr/PW=LETTA/,
         'instance_password legge requirepass sotto -T')
        or diag($o2);
    unlike($o2, qr/Insecure dependency/, 'nessuna violazione di taint');
}

done_testing();
