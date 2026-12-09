#!/usr/bin/perl
# Creazione di un'istanza: atomicita' e rilevamento dell'avvio.
#
# Due difetti reali, entrambi riprodotti sul sistema:
#
# 1) Nessun rollback. Con un binario che non parte, control(start) falliva e
#    create_instance usciva in errore lasciando quattro directory, l'utente
#    di sistema rds-<nome>, la unit systemd e la voce nello Store.
#
# 2) wait_ready non poteva mai riuscire. Confrontava $info->{uptime}, ma
#    live_info espone uptime_seconds: la funzione restituiva sempre 0. Con il
#    nuovo rollback questo faceva DISTRUGGERE istanze partite correttamente.
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $src  = File::Spec->catfile($root, 'src', 'PVE', 'RedisManager',
                               'Instances.pm');
plan skip_all => "sorgente non trovato: $src" if !-e $src;

my $code = do { local $/; open(my $fh, '<', $src) or die $!; <$fh> };

# 1. create_instance e' un wrapper atomico
my ($create) = $code =~ /(sub create_instance\s*\{.*?\n\}\n)/s;
ok(defined $create, 'create_instance estratta');
like($create, qr/_create_instance_impl/, 'il corpo reale e\' _create_instance_impl');
like($create, qr/eval\s*\{/, 'la creazione e\' protetta da eval');
like($create, qr/_rollback_failed_create\s*\(\s*\$store\s*,\s*\$name\s*\)/,
    'su errore viene invocato il rollback');
like($create, qr/return\s+\$inst/, 'in caso di successo restituisce l\'istanza');
like($create, qr/die\s+\$err/, 'in caso di errore propaga l\'errore originale');

my $i_eval = index($create, 'eval');
my $i_roll = index($create, '_rollback_failed_create');
my $i_die  = index($create, 'die $err');
ok($i_eval >= 0 && $i_roll > $i_eval && $i_die > $i_roll,
    'ordine corretto: eval -> rollback -> die');

# 2. _rollback_failed_create
my ($rb) = $code =~ /(sub _rollback_failed_create\s*\{.*?\n\}\n)/s;
ok(defined $rb, '_rollback_failed_create definita');
like($rb, qr/_delete_locked\s*\(\s*\$store\s*,\s*\$name\s*,\s*0\s*\)/,
    'il rollback delega a _delete_locked con keep_data=0');
like($rb, qr/eval\s*\{/, 'il rollback e\' best-effort (protetto da eval)');
like($rb, qr/warn|log_event/, 'un rollback incompleto viene registrato');

# 3. Nessuna pulizia duplicata
my ($impl) = $code =~ /(sub _create_instance_impl\s*\{.*?\n\}\n)/s;
ok(defined $impl, '_create_instance_impl estratta');
unlike($impl, qr/_delete_locked/,
    'la pulizia non e\' duplicata dentro _create_instance_impl');

# 4. Fallimento di avvio => errore
like($impl, qr/if\s*\(\s*!\s*wait_ready\s*\(\s*\$store\s*,\s*\$inst\s*\)\s*\)/,
    'wait_ready e\' controllato: un avvio fallito non passa inosservato');
like($impl, qr/_start_failure_reason/, 'viene raccolto il motivo del fallimento');
like($impl, qr/creazione annullata/, 'il messaggio dichiara l\'annullamento');

# 5. wait_ready usa il campo giusto
{
    my ($wr) = $code =~ /(sub wait_ready\s*\{.*?\n\}\n)/s;
    ok(defined $wr, 'wait_ready estratta');
    like($wr, qr/\$info->\{uptime_seconds\}/,
        'wait_ready cerca uptime_seconds (il campo realmente presente)');
    # Il commento nel codice cita il vecchio nome: si controllano solo le
    # righe di codice effettivo (quelle che iniziano con `return 1 if`).
    unlike($wr, qr/^\s*return 1 if \$info && defined \$info->\{uptime\}(?!_)/m,
        'wait_ready non cerca piu\' il campo inesistente $info->{uptime}');
}
like($code, qr/uptime_seconds\s*=>\s*\$info\{uptime_in_seconds\}/,
    'live_info espone uptime_seconds: coerente con wait_ready');

# 6. _start_failure_reason
my ($reason) = $code =~ /(sub _start_failure_reason\s*\{.*?\n\}\n)/s;
ok(defined $reason, '_start_failure_reason definita');
like($reason, qr/journalctl/, 'usa journalctl per il dettaglio');
like($reason, qr/motivo non disponibile/, 'ha un fallback quando nulla e\' noto');

# 7. Esito cancellazione coerente
like($code, qr/cleanup_failures\s*=>\s*\\\@remove_failures/,
    'cleanup_failures continua a essere riportato');
like($code, qr/removed\s+=>\s+\$complete/, 'removed riflette l\'esito reale');

done_testing();
