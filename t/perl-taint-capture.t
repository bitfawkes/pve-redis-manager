#!/usr/bin/perl
# _capture deve funzionare in taint mode reale (-T) come www-data.
#
# Il taint mode e' la modalita' con cui girano i demoni PVE: senza untaint
# esplicito di comando, argomenti e PATH, exec() viene rifiutato con
# "Insecure dependency in exec while running with -T switch" e il comando
# non parte (in GUI: liste vuote, errori 400 generici).
#
# Questo test esegue un processo Perl FIGLIO con -T e verifica che:
#   - un comando con percorso assoluto funzioni;
#   - un comando risolto dal PATH funzioni (PATH viene reso sicuro);
#   - un argomento con metacaratteri sia rifiutato con messaggio, non
#     eseguito;
#   - un argomento con newline sia rifiutato.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;

SKIP: {
    my $perl = $^X;
    skip 'perl non eseguibile', 1 if !-x $perl;

    my $tmp = tempdir(CLEANUP => 1);
    my $script = File::Spec->catfile($tmp, 'probe.pl');
    open(my $fh, '>', $script) or die $!;
    # Il percorso della libreria NON puo' arrivare da @ARGV: in taint mode
    # sarebbe contaminato e "use lib" fallirebbe con "Insecure dependency in
    # require". Si scrive un valore letterale nel sorgente del figlio.
    print $fh "use strict;\nuse warnings;\nuse lib '$lib';\n";
    print $fh <<'PROBE';
require PVE::RedisManager::Instances;

my @cases;
# 1. percorso assoluto
{ my ($rc,$o,$e) = PVE::RedisManager::Instances::_capture('/bin/echo', 'ciao');
  push @cases, ['assoluto', $rc, $o]; }
# 2. comando dal PATH
{ my ($rc,$o,$e) = PVE::RedisManager::Instances::_capture('echo', 'da-path');
  push @cases, ['path', $rc, $o]; }
# 3. metacaratteri: deve essere RIFIUTATO
{ my ($rc,$o,$e) = PVE::RedisManager::Instances::_capture('/bin/echo', 'a; rm -rf /');
  push @cases, ['metacaratteri', $rc, $e]; }
# 4. newline: deve essere RIFIUTATO
{ my ($rc,$o,$e) = PVE::RedisManager::Instances::_capture('/bin/echo', "a\nb");
  push @cases, ['newline', $rc, $e]; }

for my $c (@cases) {
    printf "CASE %s rc=%s payload=%s\n", $c->[0], $c->[1], ($c->[2] // '');
}
PROBE
    close($fh);

    my $out = `$perl -T $script 2>&1`;
    my $status = $?;

    is($status, 0, 'il processo figlio in -T termina senza errori')
        or diag($out);

    like($out, qr/^CASE assoluto rc=0 payload=ciao/m,
        'percorso assoluto eseguito in taint mode');
    like($out, qr/^CASE path rc=0 payload=da-path/m,
        'comando dal PATH eseguito in taint mode (PATH reso sicuro)');

    my ($meta_rc) = $out =~ /^CASE metacaratteri rc=(\d+)/m;
    ok(defined $meta_rc && $meta_rc != 0,
        'argomento con metacaratteri NON eseguito');
    like($out, qr/metacaratteri rc=\d+ payload=.*non valido/,
        'rifiuto con messaggio esplicito');

    my ($nl_rc) = $out =~ /^CASE newline rc=(\d+)/m;
    ok(defined $nl_rc && $nl_rc != 0, 'argomento con newline NON eseguito');
    unlike($out, qr/^b$/m, 'il newline non ha prodotto una seconda riga');
}

done_testing();
