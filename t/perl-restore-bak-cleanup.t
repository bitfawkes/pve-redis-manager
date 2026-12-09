#!/usr/bin/perl
# Il restore lascia <data_dir>.restore-bak-<stamp> come rete di sicurezza.
# Quando l'istanza viene ELIMINATA quel materiale deve sparire con lei.
#
# Difetto riprodotto: dopo un restore e la successiva cancellazione
# dell'istanza restava /var/lib/pve-redis/<nome>.restore-bak-<stamp> con
# dentro il vecchio dump.rdb. Nessuna funzione lo rimuoveva: la directory
# restava per sempre sotto la radice gestita, occupando spazio e
# sopravvivendo all'istanza a cui apparteneva.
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
my ($del) = $code =~ /(sub _delete_locked\s*\{.*?\n\}\n)/s;
ok(defined $del, '_delete_locked estratta');

# 1. La pulizia esiste
like($del, qr/restore-bak/, 'la cancellazione considera le directory restore-bak');
like($del, qr/\Qrestore_bak\E/, 'un eventuale fallimento viene riportato');

# 2. Il filtro e' stretto: solo <data_dir>.restore-bak-<YYYYMMDD>-<HHMMSS>
like($del, qr/\\A\\Q\$base\\E\\\.restore-bak-\\d\{8\}-\\d\{6\}\\z/,
    'il nome deve corrispondere esattamente a <data_dir>.restore-bak-<timestamp>');

# 3. Difese: niente symlink, percorso reale identico
like($del, qr/next if -l \$p/, 'i symlink sono esclusi');
like($del, qr/Cwd::realpath\(\$p\)/, 'il percorso reale viene verificato');
like($del, qr/\$real ne \$p/, 'un percorso che risolve altrove viene saltato');

# 4. La pulizia usa la data_dir REGISTRATA dell'istanza, non un input libero
my $i_inst = index($del, 'my $dd = $inst->{data_dir}');
my $i_cand = index($del, 'restore-bak-\d{8}');
ok($i_inst > 0 && $i_cand > $i_inst,
    'la base di ricerca deriva da $inst->{data_dir}');

# 5. Avviene solo quando i dati vengono eliminati
my ($guard) = $del =~ /if \(!\$keep_data\) \{(.*)\z/s;
ok(defined $guard, 'blocco condizionato da keep_data');
like($guard, qr/restore-bak/, 'con keep_data i dati restano, quindi anche il backup');

# 6. Il restore continua a creare la directory di sicurezza
my $bkp = File::Spec->catfile($root, 'src', 'PVE', 'RedisManager', 'Backup.pm');
SKIP: {
    skip 'Backup.pm assente', 2 if !-e $bkp;
    my $b = do { local $/; open(my $f, '<', $bkp) or die $!; <$f> };
    like($b, qr/\.restore-bak-\$stamp/, 'il restore crea la directory di appoggio');
    like($b, qr/rollback_dir\s*=>\s*\$aside/, 'il percorso viene riportato all\'utente');
}

done_testing();
