#!/usr/bin/perl
# Patch di integrazione PVE — verifica delle implementazioni Perl.
#
# Le patch scrivono in file di sistema (index.html.tpl e API2.pm): qui
# vengono eseguite su COPIE temporanee. Si verifica che:
#   - l'ancora mancante produca exit 2 senza toccare il file;
#   - la patch sia idempotente (seconda esecuzione: "already patched");
#   - una versione diversa sostituisca il tag precedente;
#   - API2.pm non perda MAI registrazioni esistenti (convivenza con
#     pve-ram-manager: la registrazione di RAMManager deve restare);
#   - le unit path usino gli script Perl e non piu' Python.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);

my $tmp = tempdir(CLEANUP => 1);

sub slurp {
    my ($p) = @_;
    open(my $fh, '<', $p) or return undef;
    local $/ = undef;
    my $d = <$fh>;
    close($fh);
    return $d;
}
sub spew {
    my ($p, $d) = @_;
    open(my $fh, '>', $p) or die "write $p: $!";
    print {$fh} $d;
    close($fh);
}
sub run {
    my (@cmd) = @_;
    my $pid = open(my $fh, '-|');
    if ($pid == 0) {
        open(STDERR, '>&', \*STDOUT);
        exec @cmd;
        exit 127;
    }
    my @out = <$fh>;
    close($fh);
    return (($? >> 8), join('', @out));
}

my $IDX = './payload/bin/prm-patch-index';
my $A2  = './payload/bin/prm-patch-api2';
ok(-x $IDX, 'prm-patch-index eseguibile');
ok(-x $A2,  'prm-patch-api2 eseguibile');

# --------------------------------------------------------- patch index.html
{
    my $tpl = "$tmp/index.html.tpl";
    my $anchor = "    <script type=\"text/javascript\">\n"
               . "    if (typeof(PVE) === 'undefined') PVE = {};\n";
    spew($tpl, $anchor);

    my ($rc, $out) = run($^X, $IDX, $tpl, '1.4.1', "$tmp/bk.tpl");
    is($rc, 0, 'patch index: exit 0');
    like($out, qr/^patched/m, 'patch index: segnala patched');
    ok(-f "$tmp/bk.tpl", 'patch index: creato il backup dell originale');

    my $c = slurp($tpl);
    like($c, qr/pve-redis\.js\?ver=1\.4\.1/, 'patch index: tag inserito con versione');
    is(scalar(() = $c =~ /pve-redis\.js/g), 1, 'patch index: un solo tag');

    # idempotenza
    ($rc, $out) = run($^X, $IDX, $tpl, '1.4.1');
    is($rc, 0, 'patch index: seconda esecuzione exit 0');
    like($out, qr/^already patched/m, 'patch index: idempotente');

    # versione diversa: sostituisce, non duplica
    ($rc, $out) = run($^X, $IDX, $tpl, '2.0.0');
    is($rc, 0, 'patch index: cambio versione exit 0');
    $c = slurp($tpl);
    like($c, qr/ver=2\.0\.0/, 'patch index: nuova versione');
    unlike($c, qr/ver=1\.4\.1/, 'patch index: vecchia versione rimossa');
    is(scalar(() = $c =~ /pve-redis\.js/g), 1, 'patch index: ancora un solo tag');

    # ancora assente: exit 2, file intatto
    my $bad = "$tmp/bad.tpl";
    spew($bad, "contenuto senza ancora\n");
    my $before = slurp($bad);
    ($rc, $out) = run($^X, $IDX, $bad, '1.0');
    is($rc, 2, 'patch index: ancora assente -> exit 2');
    like($out, qr/INCOMPATIBILE/, 'patch index: segnala incompatibilita');
    is(slurp($bad), $before, 'patch index: file non modificato se incompatibile');
}

# -------------------------------------------------------------- patch API2.pm
{
    my $pm = "$tmp/API2.pm";
    my $base = <<'EOT';
package PVE::API2;
use PVE::API2::Access;
use PVE::API2::Nodes;
use PVE::API2::Pool;
__PACKAGE__->register_method({
    subclass => "PVE::API2::Access",
    path => 'access',
});
__PACKAGE__->register_method({
    subclass => "PVE::API2::Pool",
    path => 'pool',
});
__PACKAGE__->register_method({
    subclass => "PVE::API2::RAMManager",
    path => 'rammanager',
});
1;
EOT
    spew($pm, $base);

    my ($rc, $out) = run($^X, $A2, $pm, "$tmp/api2.bak");
    is($rc, 0, 'patch API2: exit 0');
    like($out, qr/^patched/m, 'patch API2: segnala patched');

    my $c = slurp($pm);
    like($c, qr/^use PVE::API2::Redis;/m, 'patch API2: riga use aggiunta');
    like($c, qr/subclass => "PVE::API2::Redis"/, 'patch API2: registrazione aggiunta');
    like($c, qr/path => 'redis'/, 'patch API2: path redis');

    # convivenza: nessuna registrazione esistente persa
    like($c, qr/subclass => "PVE::API2::RAMManager"/,
        'patch API2: RAMManager conservato');
    like($c, qr/subclass => "PVE::API2::Access"/, 'patch API2: Access conservato');
    like($c, qr/subclass => "PVE::API2::Pool"/, 'patch API2: Pool conservato');
    like($c, qr/^1;/m, 'patch API2: footer del package conservato');

    # ordine alfabetico della use
    my ($pool_pos) = $c =~ /^(use PVE::API2::Pool;)/m;
    ok($pool_pos, 'patch API2: use Pool presente');
    my $redis_pos = index($c, "use PVE::API2::Redis;");
    my $nodes_pos = index($c, "use PVE::API2::Nodes;");
    my $pool_use  = index($c, "use PVE::API2::Pool;");
    cmp_ok($redis_pos, '>', $nodes_pos, 'patch API2: use Redis dopo Nodes');
    # ordine alfabetico: 'Pool' < 'Redis', quindi Redis segue Pool
    cmp_ok($redis_pos, '>', $pool_use,  'patch API2: use Redis dopo Pool (ordine alfabetico)');

    # idempotenza
    ($rc, $out) = run($^X, $A2, $pm);
    is($rc, 0, 'patch API2: seconda esecuzione exit 0');
    like($out, qr/^already patched/m, 'patch API2: idempotente');
    $c = slurp($pm);
    is(scalar(() = $c =~ /use PVE::API2::Redis;/g), 1,
        'patch API2: una sola riga use');
    is(scalar(() = $c =~ /subclass => "PVE::API2::Redis"/g), 1,
        'patch API2: una sola registrazione');
}

# ------------------------------------------------ nessun Python negli script
{
    for my $f ('./payload/bin/prm-ui-patch', './payload/bin/prm-patch-index',
               './payload/bin/prm-patch-api2', './payload/bin/prm') {
        my $s = slurp($f) // '';
        unlike($s, qr/^#!.*\bpython/m, "$f: nessun shebang Python");
        unlike($s, qr/\bpython3?\s/, "$f: non invoca python");
    }
    # le unit path usano lo script Perl
    for my $u ('./payload/services/pve-redis-ui.service',
               './payload/services/pve-redis-api2.service') {
        my $s = slurp($u) // '';
        like($s, qr{bin/prm-ui-patch}, "$u: usa prm-ui-patch");
    }
}

done_testing();
