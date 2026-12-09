#!/usr/bin/perl
# Regressione: le route API devono restituire il tipo dichiarato.
#
# PERCHE' QUESTO TEST
# -------------------
# PVE::RESTHandler valida la risposta contro il campo "returns" della rotta.
# Una rotta che dichiara returns => { type => 'object' } ma restituisce uno
# scalare (per esempio JSON::PP::true) fa fallire il formatter di pvesh con:
#
#   Not a HASH reference at /usr/share/perl5/PVE/CLIFormatter.pm line 398
#
# In produzione questo e' accaduto su DELETE /redis/instances/{name}/backups/{bid}:
# delete_backup() restituiva JSON::PP::true, la chiamata falliva DOPO aver
# cancellato i file ma PRIMA del commit della transazione, quindi il backup
# restava visibile nell'elenco e non piu' eliminabile dalla GUI.
#
# Il test verifica, per ogni rotta dichiarata, che il valore di ritorno sia
# compatibile con il tipo dichiarato. La verifica e' statica sul sorgente
# (nessuna istanza Redis reale viene toccata).
use strict;
use warnings;
use Test::More;
use File::Basename qw(dirname);
use File::Spec;

my $here = dirname(File::Spec->rel2abs(__FILE__));
my $root = $ENV{PRM_ROOT} // dirname($here);
my $api  = File::Spec->catfile($root, 'payload', 'perl', 'PVE', 'Redis.pm');

plan skip_all => "API non trovata in $api" if !-f $api;

open(my $fh, '<', $api) or die "open $api: $!";
my @lines = <$fh>;
close($fh);

# Estrae i blocchi _register(...) con name/returns e le return del code.
my @routes;
my ($cur, $ret_type, $start);
for my $i (0 .. $#lines) {
    my $l = $lines[$i];
    if ($cur && $l =~ /^\);\s*$/) {
        my $blk = join('', @lines[$start .. $i]);
        push @routes, { name => $cur, type => $ret_type, body => $blk };
        ($cur, $ret_type, $start) = (undef, undef, undef);
        next;
    }
    if (!$cur && $l =~ /^\s*name\s*=>\s*'([^']+)'/) {
        $cur = $1;
        $start = $i;
        next;
    }
    if ($cur && $l =~ /returns\s*=>\s*\{\s*type\s*=>\s*'(\w+)'/) {
        $ret_type = $1;
    }
}

ok(scalar(@routes) > 20, 'trovate ' . scalar(@routes) . ' rotte API');

# ---------------------------------------------------------------------------
# 1. Nessuna rotta object/array deve restituire uno scalare-boolean
# ---------------------------------------------------------------------------
my @bad;
for my $r (@routes) {
    next if !$r->{type} || $r->{type} eq 'null';
    # Le funzioni helper possono restituire scalari: si guardano solo le
    # return di primo livello nel blocco code.
    my @rets = ($r->{body} =~ /return\s+([^;]{1,120});/g);
    for my $v (@rets) {
        $v =~ s/^\s+//; $v =~ s/\s+$//;
        # salta le return annidate in strutture (hash/array literal)
        next if $v =~ /^[{\[]/;
        next if $v =~ /^\\/;                 # riferimento
        next if $v =~ /^_/;                  # helper locale
        next if $v =~ /PVE::RedisManager::/; # delega a un modulo
        next if $v =~ /^\$st->/ || $v =~ /^\$self->/;
        if ($v =~ /^(JSON::PP::(?:true|false)|1|0)$/) {
            push @bad, sprintf('%s (returns=%s) -> return %s',
                $r->{name}, $r->{type}, $v);
        }
    }
}

is_deeply(\@bad, [], 'nessuna rotta object restituisce uno scalare')
    or diag("rotte con tipo dichiarato incompatibile:\n  "
            . join("\n  ", @bad));

# ---------------------------------------------------------------------------
# 2. delete_backup deve restituire un hashref (caso reale del difetto)
# ---------------------------------------------------------------------------
{
    my $bp = File::Spec->catfile($root, 'src', 'PVE', 'RedisManager',
                                 'Backup.pm');
    SKIP: {
        skip 'Backup.pm assente', 3 if !-f $bp;
        my $t = do { local (@ARGV, $/) = ($bp); <> };

        like($t, qr/sub delete_backup/, 'delete_backup esiste');

        # Estrae il corpo della funzione e cerca la return.
        my ($body) = $t =~ /(sub delete_backup\s*\{.*?\n\})/s;
        ok(defined $body, 'corpo di delete_backup estratto');

        unlike($body // '', qr/return\s+JSON::PP::true\s*;/,
            'delete_backup non restituisce uno scalare boolean');
        like($body // '', qr/return\s*\{/,
            'delete_backup restituisce un hashref');
    }
}

# ---------------------------------------------------------------------------
# 3. Ogni rotta DELETE/PUT/POST che dichiara object deve avere una return
#    riconoscibile (non un valore implicito).
# ---------------------------------------------------------------------------
{
    my @no_ret;
    for my $r (@routes) {
        next if !$r->{type} || $r->{type} ne 'object';
        next if $r->{body} !~ /method\s*=>\s*'(?:PUT|POST|DELETE)'/;
        push @no_ret, $r->{name} if $r->{body} !~ /\breturn\b/;
    }
    is_deeply(\@no_ret, [], 'ogni rotta mutativa object ha una return esplicita')
        or diag("senza return: " . join(', ', @no_ret));
}

done_testing();
