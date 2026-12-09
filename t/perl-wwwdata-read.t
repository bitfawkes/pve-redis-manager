#!/usr/bin/perl
# Regressione: la WebGUI deve poter LEGGERE i file di configurazione Redis.
#
# CONTESTO DEL BUG
# ----------------
# L'API Redis (PVE::API2::Redis) viene eseguita DENTRO pveproxy, i cui worker
# girano come utente www-data. I file delle istanze vivono in
# /etc/pve-redis/<nome>/ con permessi 0640 root:rds-<nome>.
#
# www-data non appartiene a rds-<nome>, quindi la lettura falliva con
# "Permission denied". L'effetto osservabile NON era un errore HTTP: era
# peggiore, perche' silenzioso. L'endpoint rispondeva 200 con
#     {"directives": [], "disk_text": ""}
# e la scheda "Configurazione" appariva vuota pur essendo tutto "a posto".
#
# La correzione aggiunge un'ACL POSIX di sola lettura per www-data, applicata
# a ogni scrittura dei file (cosi' non si perde a un redeploy o a una modifica
# di configurazione).
#
# Questi test verificano:
#   1. che l'helper esista e conceda SOLO la lettura (mai la scrittura);
#   2. che i punti di scrittura lo invochino davvero;
#   3. che i permessi restino chiusi agli altri utenti (no 0644);
#   4. che un file reale sia leggibile da www-data.

use strict;
use warnings;
use Test::More;

my $INST   = 'src/PVE/RedisManager/Instances.pm';
my $ACL    = 'src/PVE/RedisManager/Acl.pm';

sub slurp {
    my ($p) = @_;
    open(my $fh, '<', $p) or return undef;
    local $/ = undef;
    my $d = <$fh>;
    close($fh);
    return $d;
}

my $inst = slurp($INST) // '';
my $acl  = slurp($ACL)  // '';
ok($inst ne '', 'Instances.pm leggibile');
ok($acl ne '',  'Acl.pm leggibile');

# ---------------------------------------------------------------- 1. helper
like($inst, qr/sub _grant_wwwdata_read\b/,
     'esiste la funzione _grant_wwwdata_read');

like($inst, qr/our \$WWW_DATA_USER\s*=\s*'www-data'/,
     'l utente www-data e dichiarato');

# deve concedere SOLO "r" (lettura), mai "w"
like($inst, qr/setfacl'?,\s*'-m',\s*"u:\$WWW_DATA_USER:r"/,
     'concede solo lettura (u:www-data:r)');
unlike($inst, qr/"u:\$WWW_DATA_USER:rw/,
     'non concede mai scrittura a www-data');

# la directory deve essere attraversabile, ma solo in esecuzione
like($inst, qr/"u:\$WWW_DATA_USER:x"/,
     'concede il solo attraversamento (x) sulla directory');

# ------------------------------------------------- 2. punti di applicazione
like($inst, qr/chmod\(0640, \$path\);\s*\n\s*_grant_wwwdata_read\(\$path\);/,
     '_write_text_040 applica il permesso dopo la scrittura');

like($inst, qr/chmod\(0640, \$inst->\{conf_path\}\);\s*\n\s*_grant_wwwdata_read\(\$inst->\{conf_path\}\);/,
     'il salvataggio della config applica il permesso');

like($acl, qr/PVE::RedisManager::Instances::_grant_wwwdata_read\(\$path\)/,
     'write_acl_file applica il permesso sull ACL');

# ------------------------------------------------- non si allargano i permessi
unlike($acl, qr/chmod\(0644/,
     'Acl.pm non rende leggibile l ACL a tutti (no 0644)');
# L'unico 0644 legittimo e' /etc/tmpfiles.d/pve-redis.conf, che NON contiene
# segreti. I file di configurazione e ACL devono restare 0640.
{
    my @lines = split /\n/, $inst;
    my @sospetti;
    for my $i (0 .. $#lines) {
        next if $lines[$i] !~ /chmod\(064[46], \$path\)/;
        # guarda il contesto: se riguarda tmpfiles e' ammesso
        my $ctx = join(' ', @lines[($i > 6 ? $i - 6 : 0) .. $i]);
        push @sospetti, $lines[$i] if $ctx !~ /tmpfiles/;
    }
    is(scalar(@sospetti), 0,
       'nessun 0644/0646 sui file di configurazione (solo tmpfiles)');
}

# ------------------------------------------------------- 3. verifica reale
# Se esiste una directory di istanza reale, il file deve essere leggibile da
# www-data: e' la verifica che conta davvero (non solo il codice).
SKIP: {
    my $dir = '/etc/pve-redis';
    skip 'nessuna istanza Redis installata', 1 if !-d $dir;

    my @conf = glob("$dir/*/redis.conf");
    skip 'nessun file redis.conf', 1 if !@conf;

    my $file = $conf[0];
    my $out = `su -s /bin/sh www-data -c 'head -c 1 $file' 2>&1`;
    my $rc  = $? >> 8;
    is($rc, 0, "www-data puo leggere $file (era Permission denied)");
}

done_testing();
