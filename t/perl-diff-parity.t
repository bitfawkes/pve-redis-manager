#!/usr/bin/perl
# Test di parita' fra PVE::RedisManager::Diff e prm/diff.py.
#
# I valori attesi sono prodotti da difflib e verificati byte per byte contro
# l'implementazione Perl: i casi coprono testo identico, aggiunte, rimozioni,
# sostituzioni, blocchi separati, terminatori CRLF, testi vuoti e righe vuote
# interne. Il confronto e' sull'INTERA lista di righe, non su un campione.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";

use PVE::RedisManager::Diff;

# ---------------------------------------------------------------------------
# splitlines
# ---------------------------------------------------------------------------
{
    my %casi = (
        "a\r\nb\r\n" => [ 'a', 'b' ],
        "a\nb"       => [ 'a', 'b' ],
        ''           => [],
        'x'          => ['x'],
        "a\n\nb"     => [ 'a', '', 'b' ],
        "a\rb"       => [ 'a', 'b' ],
        "a\x0Bb\x0Cc" => [ 'a', 'b', 'c' ],
        "trailing\n" => ['trailing'],
        "\n\n"       => [ '', '' ],
    );
    for my $in (sort keys %casi) {
        is_deeply([ PVE::RedisManager::Diff::_splitlines($in) ], $casi{$in},
                  "_splitlines(" . _vis($in) . ')');
    }
}

sub _vis {
    my $s = $_[0];
    $s =~ s/\r/[CR]/g;
    $s =~ s/\n/[LF]/g;
    return "'$s'";
}

# ---------------------------------------------------------------------------
# unified_diff: valori attesi generati da difflib.unified_diff
# ---------------------------------------------------------------------------
my @casi = (
    # [ a, b, a_label, b_label, atteso ]
    [ "a\nb\nc\n", "a\nx\nc\n", 'a', 'b',
      [ '--- a', '+++ b', '@@ -1,3 +1,3 @@', ' a', '-b', '+x', ' c' ] ],
    [ '', '', 'a', 'b', [] ],
    [ 'x', 'y', 'A', 'B',
      [ '--- A', '+++ B', '@@ -1 +1 @@', '-x', '+y' ] ],
    [ "a\nb", "a\nb", 'a', 'b', [] ],
    [ "1\n2\n3\n4\n5\n", "1\n2\nX\n4\n5\n", 'a', 'b',
      [ '--- a', '+++ b', '@@ -1,5 +1,5 @@', ' 1', ' 2', '-3', '+X', ' 4', ' 5' ] ],
    [ "a\r\nb\r\n", "a\r\nc\r\n", 'a', 'b',
      [ '--- a', '+++ b', '@@ -1,2 +1,2 @@', ' a', '-b', '+c' ] ],
    [ "solo\n", '', 'a', 'b',
      [ '--- a', '+++ b', '@@ -1 +0,0 @@', '-solo' ] ],
    [ '', "solo", 'a', 'b',
      [ '--- a', '+++ b', '@@ -0,0 +1 @@', '+solo' ] ],
    # blocco di cambi separato da piu' di 2*n righe uguali: due gruppi
    [ "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n",
      "a\nb\nc\nd\nX\ng\nh\ni\nj\n", 'a', 'b',
      [ '--- a', '+++ b', '@@ -2,8 +2,7 @@', ' b', ' c', ' d', '-e', '-f',
        '+X', ' g', ' h', ' i' ] ],
    # riga vuota interna rimossa
    [ "a\n\n\nb", "a\nb", 'a', 'b',
      [ '--- a', '+++ b', '@@ -1,4 +1,2 @@', ' a', '-', '-', ' b' ] ],
);

for my $c (@casi) {
    my ($a, $b, $la, $lb, $atteso) = @$c;
    my @got = PVE::RedisManager::Diff::unified_diff($a, $b, $la, $lb);
    is_deeply(\@got, $atteso,
              'unified_diff(' . _vis($a) . ', ' . _vis($b) . ')');
}

# Il contesto e' parametrizzabile come in difflib (n).
{
    my @got = PVE::RedisManager::Diff::unified_diff(
        "1\n2\n3\n4\n5\n6\n7\n", "1\n2\n3\nX\n5\n6\n7\n", 'a', 'b', 1);
    is_deeply(\@got,
              [ '--- a', '+++ b', '@@ -3,3 +3,3 @@', ' 3', '-4', '+X', ' 5' ],
              'unified_diff con contesto 1');
}

# ---------------------------------------------------------------------------
# structured_diff
# ---------------------------------------------------------------------------
{
    # Cambiando package i simboli importati da Test::More non sono piu'
    # visibili: le asserzioni vengono chiamate con il nome completo.
    package FakeConf;
    sub new { my ($c, $d) = @_; return bless { d => $d }, $c }
    sub directives { return $_[0]{d} }

    my $A = FakeConf->new({ maxmemory => '1G', save => '900 1',
                            appendonly => 'no', bind => '127.0.0.1' });
    my $B = FakeConf->new({ maxmemory => '2G', appendonly => 'yes',
                            bind => '127.0.0.1', port => '6400' });

    my $d = PVE::RedisManager::Diff::structured_diff($A, $B);
    Test::More::is_deeply($d->{added}, [ { name => 'port', new => '6400' } ],
              'structured_diff: aggiunte');
    Test::More::is_deeply($d->{removed}, [ { name => 'save', old => '900 1' } ],
              'structured_diff: rimosse');
    Test::More::is_deeply($d->{changed},
              [ { name => 'appendonly', old => 'no', new => 'yes' },
                { name => 'maxmemory', old => '1G', new => '2G' } ],
              'structured_diff: cambiate');
    Test::More::is_deeply($d->{unchanged},
              [ { name => 'bind', value => '127.0.0.1' } ],
              'structured_diff: invariate');

    # Confronto con se stessi: nessuna differenza
    my $same = PVE::RedisManager::Diff::structured_diff($A, $A);
    Test::More::is(scalar(@{ $same->{added} }), 0, 'structured_diff identico: 0 aggiunte');
    Test::More::is(scalar(@{ $same->{removed} }), 0, 'structured_diff identico: 0 rimosse');
    Test::More::is(scalar(@{ $same->{changed} }), 0, 'structured_diff identico: 0 cambiate');
    Test::More::is(scalar(@{ $same->{unchanged} }), 4, 'structured_diff identico: 4 invariate');

    # Direttive ripetute (arrayref) confrontate per contenuto
    my $X = FakeConf->new({ save => [ '900 1', '300 10' ] });
    my $Y = FakeConf->new({ save => [ '900 1', '300 10' ] });
    my $Z = FakeConf->new({ save => [ '900 1', '300 20' ] });
    Test::More::is(scalar(@{ PVE::RedisManager::Diff::structured_diff($X, $Y)->{changed} }), 0,
       'structured_diff: arrayref uguali non cambiano');
    Test::More::is(scalar(@{ PVE::RedisManager::Diff::structured_diff($X, $Z)->{changed} }), 1,
       'structured_diff: arrayref diversi cambiano');

    # Vuoti da entrambi i lati
    my $E = FakeConf->new({});
    my $r = PVE::RedisManager::Diff::structured_diff($E, $E);
    Test::More::is_deeply([ @{ $r->{added} }, @{ $r->{removed} }, @{ $r->{changed} },
                  @{ $r->{unchanged} } ], [], 'structured_diff: entrambi vuoti');
}

done_testing();
