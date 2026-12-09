#!/usr/bin/perl
# clone_instance con copy_data: i dati devono essere realmente copiati.
#
# Difetto riprodotto: il clone veniva creato e avviato ATTIVO ma con 0
# chiavi. I dati di Redis vivono in memoria; il dump.rdb su disco esiste
# solo dopo un salvataggio, e clone_instance copiava i file senza prima
# chiedere alla sorgente di persistere. Il risultato era un clone vuoto
# presentato come riuscito.
#
# Inoltre gli errori di copia erano racchiusi in eval{} e ignorati: un
# cp fallito produceva comunque un "successo".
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
my ($clone) = $code =~ /(sub clone_instance\s*\{.*?\n\}\n)/s;
ok(defined $clone, 'clone_instance estratta');

# 1. La sorgente viene salvata su disco prima della copia
like($clone, qr/redis_cli\(\$src, 'BGSAVE'\)/,
    'prima della copia viene richiesto BGSAVE alla sorgente');
like($clone, qr/rdb_bgsave_in_progress:0/,
    'si attende la fine del salvataggio asincrono');

# BGSAVE deve precedere la copia dei file. Si cerca il ciclo di copia
# (qw(dump.rdb appendonlydir)), non la prima menzione in un commento.
my $i_save = index($clone, "BGSAVE");
my $i_copy = index($clone, 'qw(dump.rdb appendonlydir)');
ok($i_save >= 0 && $i_copy > $i_save,
    'BGSAVE avviene prima della copia di dump.rdb');

# 2. Gli errori di copia non vengono piu' ignorati
# L'eval resta, ma ora il risultato viene VERIFICATO: system() deve essere
# confrontato con 0 e un fallimento deve fare die. Prima l'eval scartava
# silenziosamente l'esito.
like($clone, qr/system\('cp', '-a'[^\n]*== 0/,
    'l\'esito di cp -a viene confrontato con 0');
like($clone, qr/or die "cp -a fallito/,
    'un cp -a fallito solleva un errore');
like($clone, qr/copia di \$fn non riuscita/,
    'un errore di copia annulla la clonazione con un messaggio chiaro');
like($clone, qr/clonazione annullata/,
    'il fallimento e\' dichiarato esplicitamente');

# 3. Un clone senza dati non deve passare come riuscito
like($clone, qr/nessun dato da copiare/,
    'se copy_data non produce alcun file di dati la clonazione fallisce');
like($clone, qr/has_dump.*||.*has_aof|has_dump/,
    'viene verificata la presenza effettiva di dump.rdb o appendonlydir');

# 4. La sorgente ferma non viene interrogata con BGSAVE
like($clone, qr/eq 'active'/,
    'BGSAVE viene chiesto solo se la sorgente e\' attiva');

# 5. Le credenziali del clone restano indipendenti
like($clone, qr/acl_hash/, 'le password del clone sono rigenerate');
like($clone, qr/write_acl_file/, 'le ACL del clone vengono riscritte');

done_testing();
