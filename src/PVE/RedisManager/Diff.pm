package PVE::RedisManager::Diff;
# Diff delle configurazioni: diff testuale unificato + diff strutturato per
# direttive.
#
# Parita' funzionale con prm/diff.py.
#
# unified_diff replica difflib.unified_diff con n=3 (il default di Python):
# stessi gruppi di contesto, stesso formato di header, stessa resa delle righe
# con un solo spazio di prefisso. Python splitlines() spezza anche su \r, \f,
# \v e sui separatori Unicode: qui si usa la stessa classe di caratteri per
# non produrre differenze su file con terminatori misti.
#
# Algorithm::Diff e' nel core di Perl: nessuna dipendenza nuova.

use strict;
use warnings;

use Algorithm::Diff ();

# Contesto attorno ai cambi (il default di difflib.unified_diff).
sub context_lines { return 3 }

# Split equivalente a str.splitlines(): spezza su \n, \r\n, \r, \f, \v e sui
# separatori di riga Unicode. Un terminatore finale NON produce una riga vuota.
sub _splitlines {
    my ($text) = @_;
    return () if !defined $text || $text eq '';

    # Parser esplicito: str.splitlines() emette una riga per ogni terminatore
    # e una riga finale SOLO se il testo non termina con un terminatore.
    # "\n\n" -> ["", ""]   "a\n" -> ["a"]   "" -> []
    my $sep = qr/\r\n|[\n\r\f\x0B\x{1c}\x{1d}\x{1e}\x{85}\x{2028}\x{2029}]/;
    my @out;
    my $pos = 0;
    while ($text =~ /$sep/g) {
        my $start = $pos;
        my $len = $-[0] - $pos;
        push @out, substr($text, $start, $len);
        $pos = $+[0];
    }
    push @out, substr($text, $pos) if $pos < length($text);
    return @out;
}

# Righe di ciascun lato, con distinzione "termina con newline".
sub _lines { return [ _splitlines($_[0]) ] }

# Costruisce la lista di operazioni (come SequenceMatcher.get_opcodes).
# Ogni opcode: [tag, i1, i2, j1, j2] con tag eq|replace|delete|insert.
sub _opcodes {
    my ($a, $b) = @_;

    my @ops;          # sequenza di MATCH/DELETE/INSERT in ordine
    Algorithm::Diff::traverse_sequences($a, $b, {
        MATCH     => sub { push @ops, [ 'eq', $_[0], $_[1] ] },
        DISCARD_A => sub { push @ops, [ 'del', $_[0], undef ] },
        DISCARD_B => sub { push @ops, [ 'ins', undef, $_[1] ] },
    });

    # Raggruppa le operazioni consecutive in opcode con intervalli.
    my @out;
    my $i = 0;
    my $j = 0;
    my $k = 0;
    while ($k < @ops) {
        my $tag = $ops[$k][0];
        if ($tag eq 'eq') {
            my $start_i = $i;
            my $start_j = $j;
            while ($k < @ops && $ops[$k][0] eq 'eq') {
                $i++; $j++; $k++;
            }
            push @out, [ 'eq', $start_i, $i, $start_j, $j ];
            next;
        }
        my $start_i = $i;
        my $start_j = $j;
        my ($has_del, $has_ins) = (0, 0);
        while ($k < @ops && $ops[$k][0] ne 'eq') {
            if ($ops[$k][0] eq 'del') { $i++; $has_del = 1 }
            else                      { $j++; $has_ins = 1 }
            $k++;
        }
        my $t = ($has_del && $has_ins) ? 'replace' : ($has_del ? 'delete' : 'insert');
        push @out, [ $t, $start_i, $i, $start_j, $j ];
    }
    return \@out;
}

# Formatta un intervallo di righe: "start,count" oppure "start" se count == 1.
# Per gli intervalli vuoti Python usa start-1,0.
sub _range {
    my ($start, $stop) = @_;
    my $beginning = $start + 1;
    my $length = $stop - $start;
    if ($length == 1) {
        return "$beginning";
    }
    if ($length == 0) {
        $beginning--;
    }
    return "$beginning,$length";
}

# Traduzione letterale di SequenceMatcher.get_grouped_opcodes(n).
# Isola i gruppi di cambi con al massimo n righe di contesto. I gruppi sono
# liste di opcode [tag, i1, i2, j1, j2].
sub _grouped_opcodes {
    my ($codes, $n) = @_;
    my @codes = map { [ @$_ ] } @$codes;
    @codes = ([ 'eq', 0, 1, 0, 1 ]) if !@codes;

    # Correzione dei gruppi iniziale e finale se non contengono cambi.
    if ($codes[0][0] eq 'eq') {
        my ($tag, $i1, $i2, $j1, $j2) = @{ $codes[0] };
        $codes[0] = [ $tag, ($i1 > $i2 - $n ? $i1 : $i2 - $n), $i2,
                            ($j1 > $j2 - $n ? $j1 : $j2 - $n), $j2 ];
    }
    if ($codes[-1][0] eq 'eq') {
        my ($tag, $i1, $i2, $j1, $j2) = @{ $codes[-1] };
        $codes[-1] = [ $tag, $i1, ($i2 < $i1 + $n ? $i2 : $i1 + $n),
                             $j1, ($j2 < $j1 + $n ? $j2 : $j1 + $n) ];
    }

    my $nn = $n + $n;
    my @groups;
    my @group;
    for my $c (@codes) {
        my ($tag, $i1, $i2, $j1, $j2) = @$c;
        # Un intervallo lungo senza cambi chiude il gruppo corrente.
        if ($tag eq 'eq' && $i2 - $i1 > $nn) {
            push @group, [ $tag, $i1, ($i2 < $i1 + $n ? $i2 : $i1 + $n),
                                 $j1, ($j2 < $j1 + $n ? $j2 : $j1 + $n) ];
            push @groups, [ @group ];
            @group = ();
            $i1 = $i1 > $i2 - $n ? $i1 : $i2 - $n;
            $j1 = $j1 > $j2 - $n ? $j1 : $j2 - $n;
        }
        push @group, [ $tag, $i1, $i2, $j1, $j2 ];
    }
    if (@group && !(scalar(@group) == 1 && $group[0][0] eq 'eq')) {
        push @groups, [ @group ];
    }
    return @groups;
}

# difflib.unified_diff(a, b, fromfile, tofile, lineterm="") -> lista di righe.
sub unified_diff {
    my ($a_text, $b_text, $a_label, $b_label, $n) = @_;
    $a_label = 'a' if !defined $a_label;
    $b_label = 'b' if !defined $b_label;
    $n = context_lines() if !defined $n;

    my $a = _lines($a_text);
    my $b = _lines($b_text);
    my @groups = _grouped_opcodes(_opcodes($a, $b), $n);

    my @out;
    my $started = 0;
    for my $group (@groups) {
        if (!$started) {
            push @out, "--- $a_label";
            push @out, "+++ $b_label";
            $started = 1;
        }
        my $first = $group->[0];
        my $last  = $group->[-1];
        push @out, '@@ -' . _range($first->[1], $last->[2])
                 . ' +' . _range($first->[3], $last->[4]) . ' @@';

        for my $g (@$group) {
            my ($tag, $i1, $i2, $j1, $j2) = @$g;
            if ($tag eq 'eq') {
                push @out, ' ' . $a->[$_] for $i1 .. $i2 - 1;
            } elsif ($tag eq 'delete') {
                push @out, '-' . $a->[$_] for $i1 .. $i2 - 1;
            } elsif ($tag eq 'insert') {
                push @out, '+' . $b->[$_] for $j1 .. $j2 - 1;
            } else {   # replace
                push @out, '-' . $a->[$_] for $i1 .. $i2 - 1;
                push @out, '+' . $b->[$_] for $j1 .. $j2 - 1;
            }
        }
    }

    return @out;
}

# Confronto tra due RedisConf: direttive aggiunte, rimosse, cambiate.
sub structured_diff {
    my ($a_conf, $b_conf) = @_;
    my $a = $a_conf->directives();
    my $b = $b_conf->directives();

    my (@added, @removed, @changed, @unchanged);
    my %names = map { $_ => 1 } (keys %$a, keys %$b);
    for my $name (sort keys %names) {
        my $in_a = exists $a->{$name};
        my $in_b = exists $b->{$name};
        my $va = $a->{$name};
        my $vb = $b->{$name};

        if (!$in_b) {
            push @removed, { name => $name, old => $va };
        } elsif (!$in_a) {
            push @added, { name => $name, new => $vb };
        } elsif (_ne($va, $vb)) {
            push @changed, { name => $name, old => $va, new => $vb };
        } else {
            push @unchanged, { name => $name, value => $va };
        }
    }
    return {
        added     => \@added,
        removed   => \@removed,
        changed   => \@changed,
        unchanged => \@unchanged,
    };
}

# Confronto tollerante a scalari e arrayref (RedisConf::get puo' restituire
# un arrayref per le direttive ripetute).
sub _ne {
    my ($x, $y) = @_;
    my $rx = ref $x;
    my $ry = ref $y;
    return 1 if $rx ne $ry;
    if ($rx eq 'ARRAY') {
        return 1 if scalar(@$x) != scalar(@$y);
        for my $i (0 .. $#$x) {
            return 1 if "$x->[$i]" ne "$y->[$i]";
        }
        return 0;
    }
    return "$x" ne "$y";
}

1;
