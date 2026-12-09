#!/usr/bin/perl
# get_backup deve rifiutare i componenti di path traversal.
#
# Difetto reale: l'identificativo di backup veniva decontaminato con
# /\A([A-Za-z0-9_.-]+)\z/, che accetta "." e "..". Poiche'
# _instance_backup_dir costruisce "$backup_dir/$inst/$bid", un bid pari a
# ".." produceva
#
#   .../var/backups/<istanza>/..      ==  .../var/backups/
#
# cioe' la directory che contiene i backup di TUTTE le istanze: meta.json e
# i file di altre istanze diventavano raggiungibili (verificato). Lo stesso
# valeva per il nome istanza.
#
# La correzione controlla i SEGMENTI del percorso: "." e ".." non sono mai
# identificativi validi, mentre nomi legittimi che contengono due punti
# consecutivi (es. "a..b") non vengono rifiutati per un match ingenuo.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

my $tmp = tempdir(CLEANUP => 1);
$ENV{PRM_DATA_HOME} = File::Spec->catdir($tmp, 'home');

require PVE::RedisManager::Backup;

my $GOOD_BID = 'b20261209-113514-5e3c55';

# Un backup reale per l'istanza koinium.
my $koinium_dir = File::Spec->catdir($ENV{PRM_DATA_HOME}, 'var', 'backups',
                                     'koinium', $GOOD_BID);
make_path($koinium_dir);
# Directory sentinella FUORI dall'istanza: non deve essere raggiungibile.
make_path(File::Spec->catdir($ENV{PRM_DATA_HOME}, 'var', 'backups', 'altra',
                             $GOOD_BID));

sub bd {
    my ($inst, $bid) = @_;
    my ($r) = eval { PVE::RedisManager::Backup::get_backup($inst, $bid) };
    return ($r, $@);
}

# ===========================================================================
# 1. Componenti di traversal nell'id di backup: rifiutati
# ===========================================================================
# Sono i segmenti "." e ".." a essere pericolosi. "x.." e "..x" sono nomi
# singoli (nessuna barra), quindi non possono uscire dalla directory: per
# loro l'esito corretto e' "backup non trovato", non "non valido".
for my $bad ('.', '..', '../..', '...', '.hidden') {
    my ($r, $err) = bd('koinium', $bad);
    ok(!defined $r, "bid '$bad' rifiutato");
    like($err, qr/non valido/, "bid '$bad': messaggio esplicito");
}
for my $notfound (qw(x..)) {
    my ($r, $err) = bd('koinium', $notfound);
    ok(!defined $r, "bid '$notfound' rifiutato");
    like($err, qr/non trovato/,
        "bid '$notfound': non e' traversal, risulta non trovato");
}
# "..x" inizia con un punto: la forma richiesta e' [A-Za-z0-9]... quindi
# viene rifiutato come non valido (un id di backup reale inizia con 'b').
{
    my ($r, $err) = bd('koinium', '..x');
    ok(!defined $r, 'bid "..x" rifiutato');
    like($err, qr/non valido/, 'bid "..x": rifiutato per la forma');
}

# ===========================================================================
# 2. Componenti di traversal nel nome istanza: rifiutati
# ===========================================================================
for my $bad ('.', '..', '../..') {
    my ($r, $err) = bd($bad, $GOOD_BID);
    ok(!defined $r, "istanza '$bad' rifiutata");
    like($err, qr/non valido/, "istanza '$bad': messaggio esplicito");
}

# ===========================================================================
# 3. Il traversal non raggiunge la directory di un'altra istanza
# ===========================================================================
{
    my ($r) = bd('koinium', '..');
    ok(!defined $r, 'bid ".." non restituisce la directory padre');
}

# ===========================================================================
# 4. Gli identificativi legittimi continuano a funzionare
# ===========================================================================
{
    my ($r, $err) = bd('koinium', $GOOD_BID);
    ok(defined $r, 'bid legittimo accettato') or diag($err);
    is($r, $koinium_dir, 'il percorso e\' quello atteso');
}

# ===========================================================================
# 5. Il nome istanza con due punti consecutivi resta valido
#    (non e' traversal: e' un segmento singolo)
# ===========================================================================
{
    my $odd = File::Spec->catdir($ENV{PRM_DATA_HOME}, 'var', 'backups',
                                 'a..b', $GOOD_BID);
    make_path($odd);
    my ($r) = eval { PVE::RedisManager::Backup::get_backup('a..b', $GOOD_BID) };
    ok(defined $r, 'istanza "a..b" accettata: non e\' traversal');
}

# ===========================================================================
# 6. Un bid inesistente resta un errore "non trovato", non un traversal
# ===========================================================================
{
    my ($r, $err) = bd('koinium', 'b20200101-000000-abcdef');
    ok(!defined $r, 'bid inesistente rifiutato');
    like($err, qr/non trovato/, 'il messaggio parla di backup non trovato');
}

done_testing();
