#!/usr/bin/perl
# prm-cutover — verifica del piano di cutover.
#
# Il cutover NON viene eseguito: si verifica che
#   - senza --execute non tocchi nulla (modalita' piano);
#   - le pre-condizioni vengano controllate;
#   - la procedura e il rollback siano descritti e implementati;
#   - i criteri di successo siano oggettivi e verificabili;
#   - Redis non sia mai riavviato dalla procedura.
use strict;
use warnings;
use Test::More;

my $CLI = 'payload/bin/prm-cutover';
ok(-f $CLI, 'prm-cutover esiste');
ok(-x $CLI, 'prm-cutover e\' eseguibile');

my $src = do {
    open(my $fh, '<', $CLI) or die "open $CLI: $!";
    local $/ = undef;
    <$fh>;
};

# ------------------------------------------------------------ modalita' piano
{
    # PRM_CUTOVER_SKIP_TESTS evita la ricorsione: prm-cutover esegue la
    # suite con `prove`, che rieseguirebbe questo stesso test.
    local $ENV{PRM_CUTOVER_SKIP_TESTS} = 1;
    my $out = qx{perl -I src $CLI 2>&1};
    my $rc = $? >> 8;
    is($rc, 0, 'senza --execute: exit 0 (pre-condizioni soddisfatte)');
    like($out, qr/MODALITA' PIANO/, 'dichiara di essere in modalita\' piano');
    like($out, qr/nessuna modifica eseguita/, 'nessuna modifica eseguita');
    like($out, qr/richiede autorizzazione/, 'richiede autorizzazione esplicita');

    # non deve creare snapshot in modalita' piano
    like($out, qr/\(piano\)/ , 'mostra le azioni come piano');
    unlike($out, qr/snapshot in .* creato/i, 'nessuno snapshot creato');
}

# ------------------------------------------------------------- pre-condizioni
{
    like($src, qr/suite di test non passa/, 'verifica la suite di test');
    like($src, qr/PVE::API2::Redis non compila/, 'verifica la compilazione API2');
    like($src, qr/bin\/prm non eseguibile/, 'verifica la CLI');
    like($src, qr/nessun file Python nel repository/, 'verifica assenza di Python');
    like($src, qr/Redis non in esecuzione/, 'verifica che Redis sia attivo');
}

# ------------------------------------------------------------------ procedura
{
    like($src, qr/arresto del servizio Python/, 'passo: arresto servizio Python');
    like($src, qr/installazione dello stack Perl/, 'passo: installazione Perl');
    like($src, qr/riavvio di pveproxy/, 'passo: riavvio pveproxy');
    like($src, qr/verifica post-cutover/, 'passo: verifica post-cutover');

    # rollback implementato
    like($src, qr/--rollback/, 'rollback previsto');
    like($src, qr/ripristino da/, 'rollback ripristina uno snapshot');
}

# -------------------------------------------------------- criteri di successo
{
    like($src, qr{pvesh.*get.*?/redis}, 'criterio: pvesh get /redis');
    like($src, qr{instances.*--output-format|/redis/instances}, 'criterio: elenco istanze');
    like($src, qr/processo Python del manager ancora attivo/,
        'criterio: nessun processo Python');
    like($src, qr/pve-redis-manager\.service attivo/, 'criterio: servizio attivo');
    like($src, qr/Redis invariato/, 'criterio: Redis non riavviato');

    # la violazione su Redis e' esplicita
    like($src, qr/VIOLAZIONE/, 'il riavvio di Redis e\' trattato come violazione');
}

# ------------------------------------------------------ sicurezza dell'esecuzione
{
    # nessun comando distruttivo su Redis
    unlike($src, qr{redis-cli\s+(?:-p\s+\d+\s+)?(?:FLUSH|RESET|SHUTDOWN|ACL\s+LOAD)},
        'nessun comando distruttivo su Redis');
    unlike($src, qr{systemctl\s+(?:restart|stop|reload)\s+(?:pveredis|redis)},
        'nessun riavvio dei servizi Redis');
}

done_testing();
