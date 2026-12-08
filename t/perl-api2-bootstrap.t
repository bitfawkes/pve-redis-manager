#!/usr/bin/perl
# Regressioni scoperte durante il cutover reale.
#
# 1. PVE::API2::Redis viene caricato da pveproxy, che gira con -T e i cui
#    worker girano come utente www-data. Il modulo NON deve quindi toccare
#    @INC ne' puntare a directory non leggibili da www-data (/root).
#
#    STORIA: una prima versione aggiungeva <PRM_HOME>/src a @INC con un
#    unshift. Poiche' /root/pve-redis-manager e' 0700, ogni ricerca di modulo
#    trovava un candidato non leggibile e falliva con
#      "Can't locate AnyEvent/Log.pm: ... Permission denied"
#    mettendo pveproxy in crash-loop e rendendo irraggiungibile la WebGUI.
#    La soluzione definitiva e' installare i moduli in /usr/share/perl5/PVE/
#    RedisManager (gia' in @INC, leggibile da tutti) e non toccare @INC.
#
# 2. La patch di API2.pm NON deve dichiarare fragmentDelimiter: impedisce il
#    routing annidato nativo (/redis/instances, /redis/system/info, ...).
#
# 3. Il warning "Statement unlikely to be reached" su exec non deve comparire:
#    sporcherebbe l'output JSON restando visibile nei log e nelle risposte.
#
# 4. Ogni exec deve passare da PVE::RedisManager::Exec: sotto -T un exec con
#    argomenti contaminati viene rifiutato ("Insecure dependency in exec") e
#    il comando non parte, con liste vuote in GUI.
use strict;
use warnings;
use Test::More;

my $API = 'payload/perl/PVE/Redis.pm';

sub slurp {
    my ($p) = @_;
    open(my $fh, '<', $p) or return undef;
    local $/ = undef;
    my $d = <$fh>;
    close($fh);
    return $d;
}

my $src = slurp($API) // '';
ok($src ne '', 'modulo API2 leggibile');

# ------------------------------------- 1. nessuna modifica di @INC
{
    unlike($src, qr/^BEGIN\s*\{/m,
        'nessun blocco BEGIN (non serve modificare @INC)');
    unlike($src, qr/unshift\s+\@INC/,
        'nessun unshift su @INC');
    unlike($src, qr/push\s+\@INC/,
        'nessun push su @INC');
    unlike($src, qr{/root/pve-redis-manager},
        'nessun percorso hardcoded sotto /root (non leggibile da www-data)');

    # Il modulo deve caricarsi con l'@INC standard, senza -I: e' esattamente
    # la condizione di pveproxy.
    my $out = qx{perl -e 'require PVE::API2::Redis; print "OK"' 2>&1};
    like($out, qr/OK/, 'il modulo si carica dal solo @INC di sistema')
        or diag("output: $out");

    # E deve restare caricabile anche simulando l'utente dei worker.
    # NOTA: nessun -I qui. Sotto `prove -I src` la variabile PERL5OPT/le
    # opzioni si propagano al figlio e gli farebbero cercare i moduli in
    # /root/pve-redis-manager/src, che www-data non puo' leggere: il test
    # verificherebbe la cosa sbagliata (deve usare il solo @INC di sistema).
    local $ENV{PERL5LIB} = '';
    local $ENV{PERL5OPT} = '';
    my $wu = qx{su -s /bin/sh www-data -c 'env -u PERL5LIB -u PERL5OPT perl -e "require PVE::API2::Redis; print qq{OK}"' 2>&1};
    like($wu, qr/OK/, 'il modulo si carica come utente www-data')
        or diag("output: $wu");
}

# --------------------------------- 2. patch API2.pm senza fragmentDelimiter
{
    my $patch = slurp('payload/bin/prm-patch-api2') // '';
    ok($patch ne '', 'prm-patch-api2 leggibile');
    unlike($patch, qr/fragmentDelimiter/,
        'la patch non introduce fragmentDelimiter (routing annidato nativo)');
    like($patch, qr/path => .redis./,
        'la patch registra comunque il subclass su path redis');
    like($patch, qr/API2::Pool/,
        'la patch usa la registrazione di Pool come ancora');
    like($patch, qr/register_method/,
        'la patch manipola register_method in modo additivo');
    unlike($patch, qr/\bsplice\b/,
        'la patch non usa splice (nessuna rimozione di righe)');
}

# ------------------------------------------- 3. nessun warning exec spurio
{
    my $out = qx{perl -I src -I payload/perl -c payload/perl/PVE/Redis.pm 2>&1};
    unlike($out, qr/Statement unlikely to be reached/,
        'PVE/Redis.pm compila senza il warning "Statement unlikely"');

    my $bsrc = slurp('src/PVE/RedisManager/Backup.pm') // '';
    my $bout = qx{perl -I src -c src/PVE/RedisManager/Backup.pm 2>&1};
    unlike($bout, qr/Statement unlikely to be reached/,
        'Backup.pm compila senza il warning "Statement unlikely"');
    like($bsrc, qr/no warnings 'exec'/, 'Backup.pm silenzia il warning exec');
}

# --------------------------- 4. tutti gli exec passano da Exec::prepare
{
    for my $m (qw(Backup Caps Instances Metrics Validate)) {
        my $body = slurp("src/PVE/RedisManager/$m.pm") // '';
        ok($body ne '', "$m.pm leggibile");
        like($body, qr/use PVE::RedisManager::Exec;/,
            "$m.pm importa PVE::RedisManager::Exec");
        like($body, qr/Exec::prepare\(/,
            "$m.pm valida gli argomenti prima di exec");

        my @execs = ($body =~ /exec \{/g);
        my @preps = ($body =~ /Exec::prepare\(/g);
        cmp_ok(scalar(@preps), '>=', scalar(@execs),
            "$m.pm: prepare presente per ogni exec ("
            . scalar(@execs) . ' exec, ' . scalar(@preps) . ' prepare)');
    }

    # Il modulo Exec non deve MAI ammettere una shell con -c: renderebbe
    # eseguibile un argomento come "echo a; rm -rf /".
    my $eout = qx{perl -I src -MPVE::RedisManager::Exec -e 'eval { PVE::RedisManager::Exec::prepare("bash","-c","echo a; rm -rf /") }; print \$@ ? "RIFIUTATO" : "ACCETTATO"' 2>&1};
    like($eout, qr/RIFIUTATO/, 'shell con -c rifiutata (nessuna injection)');

    my $ok = qx{perl -I src -MPVE::RedisManager::Exec -e 'eval { PVE::RedisManager::Exec::prepare("systemctl","--version") }; print \$@ ? "ERR" : "OK"' 2>&1};
    like($ok, qr/OK/, 'comando normale accettato');
}

done_testing();
