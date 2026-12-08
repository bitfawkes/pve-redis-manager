#!/usr/bin/perl
# bin/prm — verifica del contratto CLI in Perl.
#
# Copre: codici di uscita, forma JSON, comandi usati dai timer systemd,
# delega dell'autenticazione a PVE (Decisione A) e assenza del vecchio
# server HTTP standalone.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use JSON::PP;

my $tmp = tempdir(CLEANUP => 1);
my $home = "$tmp/home";
mkdir $home or die $!;
mkdir "$home/var" or die $!;
mkdir "$home/etc" or die $!;
open(my $vf, '>', "$home/VERSION") or die $!;
print {$vf} "9.9.9\n";
close($vf);
# store vuoto valido
open(my $sf, '>', "$home/var/store.json") or die $!;
print {$sf} JSON::PP->new->canonical->encode({
    instances => {}, profiles => {}, workloads => {}, changes => {},
    settings => {}, logs => [],
});
close($sf);

my $CLI = 'payload/bin/prm';
ok(-f $CLI, 'bin/prm esiste');
ok(-x $CLI, 'bin/prm e\' eseguibile');

# Completa l'ambiente per il CLI: PRM_HOME isolato e src nel percorso.
local $ENV{PRM_HOME} = $home;

sub run_cli {
    my (@args) = @_;
    my $cmd = join(' ', map { "'$_'" } ("perl", "-I", "src", $CLI, @args));
    my $out = qx{$cmd 2>/dev/null};
    my $rc = $? >> 8;
    return ($rc, $out);
}

sub decode_or_undef {
    my ($txt) = @_;
    return undef if !defined $txt || $txt !~ /\S/;
    my $d = eval { JSON::PP->new->decode($txt) };
    return $d;
}

# ------------------------------------------------------------- uso e comandi
{
    my ($rc, $out) = run_cli();
    is($rc, 2, 'nessun argomento -> exit 2 (uso errato)');
    like($out, qr/^uso: prm/m, 'mostra la guida');

    ($rc, $out) = run_cli('--help');
    is($rc, 0, '--help -> exit 0');

    ($rc, $out) = run_cli('comando-inesistente');
    is($rc, 2, 'comando sconosciuto -> exit 2');

    ($rc, $out) = run_cli('system', '--opzione-ignota');
    is($rc, 1, 'opzione sconosciuta -> exit 1');
    my $d = decode_or_undef($out);
    ok($d && $d->{error}, 'errore riportato come {"error": ...}');
}

# ------------------------------------------------------------- comando system
{
    my ($rc, $out) = run_cli('system');
    is($rc, 0, 'system -> exit 0');
    my $d = decode_or_undef($out);
    ok($d, 'system: output JSON valido');
    is($d->{manager_version}, '9.9.9', 'system: versione letta da VERSION');
    is($d->{instances}, 0, 'system: conteggio istanze');
}

# ------------------------------------------------ contratto dei timer systemd
{
    # I timer generati da Backup eseguono: prm backup run <instance> --mode <m>
    my ($rc, $out) = run_cli('backup', 'run', 'inesistente', '--mode', 'full');
    is($rc, 1, 'backup run su istanza assente -> exit 1');
    my $d = decode_or_undef($out);
    ok($d && $d->{error}, 'backup run: errore esplicito');
    like($d->{error}, qr/istanza 'inesistente' non trovata/,
        'backup run: messaggio del modulo, non di parsing');

    # senza istanza: errore di uso, non di modulo
    ($rc, $out) = run_cli('backup', 'list');
    is($rc, 1, 'backup list senza istanza -> exit 1');
    $d = decode_or_undef($out);
    like($d->{error}, qr/nome istanza richiesto/, 'backup: istanza obbligatoria');
}

# ------------------------------------------------- Decisione A: utenti = PVE
{
    my ($rc, $out) = run_cli('user', 'list');
    is($rc, 1, 'user -> exit 1 (nessun utente locale)');
    my $d = decode_or_undef($out);
    ok($d && $d->{error}, 'user: errore riportato');
    like($d->{error}, qr/delegata a Proxmox VE/, 'user: delega a PVE');
    unlike($d->{error}, qr/creato|aggiunto/i, 'user: nessuna creazione locale');
}

# ------------------------------------------- serve: non piu' server autonomo
{
    my ($rc, $out) = run_cli('serve');
    is($rc, 1, 'serve -> exit 1');
    my $d = decode_or_undef($out);
    like($d->{error}, qr/pveproxy|PVE::API2::Redis/,
        'serve: indirizza a pveproxy/PVE::API2::Redis');
}

# ---------------------------------------------------- elenchi e stato nuclei
{
    my ($rc, $out) = run_cli('instance', 'list');
    is($rc, 0, 'instance list -> exit 0');
    my $d = decode_or_undef($out);
    ok(ref $d eq 'ARRAY', 'instance list: array JSON');

    ($rc, $out) = run_cli('instance', 'status', 'inesistente');
    is($rc, 1, 'instance status assente -> exit 1');
    $d = decode_or_undef($out);
    like($d->{error}, qr/non trovata/, 'instance status: errore esplicito');

    ($rc, $out) = run_cli('instance');
    is($rc, 1, 'instance senza azione -> exit 1');
}

# ------------------------------------------------------------- src in @INC
{
    # Il CLI deve trovare i moduli da ../src rispetto al proprio percorso.
    my $src = do { local $/; open(my $fh, '<', $CLI) or die; <$fh> };
    like($src, qr/FindBin/, 'bin/prm usa FindBin per il percorso dei moduli');
    like($src, qr/\.\.\/src/, 'bin/prm aggiunge ../src a @INC');
    unlike($src, qr/uvicorn|python/i, 'bin/prm non richiama Python');
}

done_testing();
