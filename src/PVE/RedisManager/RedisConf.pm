package PVE::RedisManager::RedisConf;

# Parser/writer order-preserving per redis.conf.
# Porting 1:1 di prm/redisconf.py.
#
# Garantisce:
#  - round-trip esatto delle righe non modificate (commenti, blank, ordine);
#  - preservazione delle direttive sconosciute/custom (mai cancellate);
#  - modifica puntuale delle direttive esistenti mantenendo l'indentazione;
#  - inserimento di nuove direttive senza distruggere le personalizzazioni.

use strict;
use utf8;
use warnings;

my $TOKEN_RE = qr/^[a-zA-Z_][a-zA-Z0-9_-]*$/;
my $NAME_RE  = qr/^\s*([a-zA-Z][a-zA-Z0-9_-]*)\b/;

# ---------------------------------------------------------------------------
# Normalizzazione dei valori
# ---------------------------------------------------------------------------

sub normalize_redis_value {
    my ($name, $value) = @_;
    return undef if !defined $value;

    my $text = "$value";
    $text =~ s/^\s+//;
    $text =~ s/\s+$//;

    # dimensioni: 512mb, 1.5gb, 100k, 2gib ...
    if ($text =~ /^([0-9]+(?:\.[0-9]+)?)(b|kb|mb|gb|tb|k|m|g|t|kib|mib|gib|tib)$/i) {
        my ($amount, $unit) = ($1 + 0, lc $2);
        my $base = 1024;
        my $exp = $unit =~ /^k/ ? 1
                : $unit =~ /^m/ ? 2
                : $unit =~ /^g/ ? 3
                : $unit =~ /^t/ ? 4
                : 0;
        my $bytes = int($amount * ($base ** $exp));
        return "$bytes";
    }

    my %SIZE_DIRECTIVES = map { $_ => 1 } qw(
        maxmemory repl-backlog-size proto-max-bulk-len
        client-query-buffer-limit active-defrag-ignore-bytes
    );
    if ($SIZE_DIRECTIVES{$name} && $text =~ /^[0-9]+$/) {
        return "" . int($text);
    }

    my $low = lc $text;
    return 'yes' if $low eq 'yes' || $low eq 'on' || $low eq 'true' || $low eq '1';
    return 'no'  if $low eq 'no'  || $low eq 'off' || $low eq 'false' || $low eq '0';

    return $text;
}

# ---------------------------------------------------------------------------
# Tokenizzazione come sdssplitargs di Redis
# ---------------------------------------------------------------------------

# Restituisce (arrayref di argomenti, $errore).
sub split_args {
    my ($text, $line_no) = @_;
    $line_no = 0 if !defined $line_no;
    $text = '' if !defined $text;

    my @args;
    my $cur = '';
    my $i = 0;
    my $n = length($text);

    while ($i < $n) {
        my $c = substr($text, $i, 1);

        # spazi
        if ($c =~ /\s/) { $i++; next; }

        # commento: resto della riga ignorato
        last if $c eq '#';

        if ($c eq '"' || $c eq "'") {
            my $quote = $c;
            $i++;
            my $closed = 0;
            while ($i < $n) {
                $c = substr($text, $i, 1);
                if ($c eq '\\' && $i + 1 < $n) {
                    my $nxt = substr($text, $i + 1, 1);
                    if ($nxt =~ /["'\\ntrbax]/) {
                        if ($nxt eq 'n')    { $cur .= "\n"; }
                        elsif ($nxt eq 't') { $cur .= "\t"; }
                        elsif ($nxt eq 'r') { $cur .= "\r"; }
                        elsif ($nxt eq 'b') { $cur .= "\b"; }
                        elsif ($nxt eq 'a') { $cur .= "\a"; }
                        elsif ($nxt eq 'x' && $i + 3 < $n) {
                            my $hex = substr($text, $i + 2, 2);
                            if ($hex =~ /^[0-9a-fA-F]{2}$/) {
                                $cur .= chr(hex($hex));
                                $i += 3;
                            } else {
                                $cur .= $nxt;
                            }
                        } else {
                            $cur .= $nxt;
                        }
                        $i += 2;
                        next;
                    }
                    return (undef, "riga $line_no: escape non valido");
                }
                if ($c eq $quote) {
                    $closed = 1;
                    $i++;
                    last;
                }
                $cur .= $c;
                $i++;
            }
            return (undef, "riga $line_no: virgolette non chiuse") if !$closed;
            next;
        }

        # token non quotato
        while ($i < $n) {
            my $ch = substr($text, $i, 1);
            last if $ch =~ /\s/;
            last if $ch eq '#';
            $cur .= $ch;
            $i++;
        }
        if ($cur ne '') {
            push @args, $cur;
            $cur = '';
        }
    }

    push @args, $cur if $cur ne '';
    return (\@args, undef);
}

# ---------------------------------------------------------------------------
# Oggetto RedisConf
# ---------------------------------------------------------------------------

sub new {
    my ($class, %opts) = @_;
    my $self = bless {
        path    => $opts{path},
        entries => [],
        _index  => {},
    }, $class;
    $self->parse($opts{text}) if defined $opts{text};
    return $self;
}

sub parse {
    my ($self, $text) = @_;
    $text = '' if !defined $text;
    $self->{entries} = [];
    $self->{_index}  = {};

    my @lines = split /\n/, $text, -1;
    # split produce un elemento vuoto finale se il testo finisce con \n:
    # va scartato, come fa splitlines() di Python.
    pop @lines if @lines && $lines[-1] eq '' && $text =~ /\n$/;

    my $i = 0;
    for my $line (@lines) {
        $i++;
        my $stripped = $line;
        $stripped =~ s/^\s+//;
        $stripped =~ s/\s+$//;

        if ($stripped eq '') {
            push @{ $self->{entries} },
                { kind => 'blank', name => undef, args => undef,
                  raw => $line, line_no => $i };
            next;
        }
        if ($stripped =~ /^#/) {
            push @{ $self->{entries} },
                { kind => 'comment', name => undef, args => undef,
                  raw => $line, line_no => $i };
            next;
        }
        my ($name) = $line =~ $NAME_RE;
        if (!defined $name) {
            push @{ $self->{entries} },
                { kind => 'comment', name => undef, args => undef,
                  raw => $line, line_no => $i };
            next;
        }
        my $lname = lc $name;
        my ($m_start) = $line =~ /^(\s*[a-zA-Z][a-zA-Z0-9_-]*)/;
        my $tail = substr($line, length($m_start // ''));
        my ($args, $err) = split_args($tail, $i);
        die $err if defined $err;
        $args = [] if !@$args;

        my $entry = { kind => 'directive', name => $lname, args => $args,
                      raw => $line, line_no => $i };
        push @{ $self->{entries} }, $entry;
        push @{ $self->{_index}->{$lname} }, $entry;
    }
    return $self;
}

sub load {
    my ($class, $path) = @_;
    # NIENTE layer :encoding.
    # pveproxy esegue l'API con -T (taint mode) e come www-data. Il layer
    # :encoding carica Encode a runtime con un 'require' che coinvolge il
    # percorso del file appena aperto, e sotto -T questo provoca:
    #   Insecure dependency in require while running with -T switch
    # Il risultato era che OGNI lettura della configurazione falliva dentro
    # pveproxy: requirepass non veniva letto, redis-cli partiva senza
    # autenticazione, INFO restituiva solo "NOAUTH" e quindi TUTTI i campi
    # live (uptime, clients, keys, memory) arrivavano a null nella WebGUI.
    # I file di configurazione Redis sono ASCII/UTF-8 gia' validi come byte:
    # una lettura binaria e' equivalente e non tocca Encode.
    open(my $fh, '<', $path)
        or die "impossibile leggere $path: $!\n";
    binmode($fh);
    local $/ = undef;
    my $text = <$fh>;
    close($fh);
    return $class->new(text => $text, path => $path);
}

# ---------------------------------------------------------------------------
# Interrogazione
# ---------------------------------------------------------------------------

# Valore della prima occorrenza: stringa per direttive singole, arrayref per
# multiple. Una direttiva senza argomenti vale "". Mai arrayref vuoto.
sub get {
    my ($self, $name) = @_;
    my $hits = $self->{_index}->{lc $name} // [];
    return undef if !@$hits;
    my @vals = map { join(' ', @{ $_->{args} }) } grep { @{ $_->{args} } } @$hits;
    return '' if !@vals;
    return $vals[0] if @vals == 1;
    return \@vals;
}

sub get_all {
    my ($self, $name) = @_;
    my $hits = $self->{_index}->{lc $name} // [];
    return [ map { join(' ', @{ $_->{args} }) } grep { @{ $_->{args} } } @$hits ];
}

sub names {
    my ($self) = @_;
    return [ sort keys %{ $self->{_index} } ];
}

# Accessor pubblici sulle entry. Redis.pm, Diff.pm e Backup.pm li usano per
# scorrere il file di configurazione riga per riga; senza di essi si otteneva
#   Can't locate object method "entries" via package "PVE::RedisManager::RedisConf"
# e la scheda Configurazione restava vuota (HTTP 400).
sub entries {
    my ($self) = @_;
    return $self->{entries} // [];
}

sub path { return $_[0]->{path} }

sub has {
    my ($self, $name) = @_;
    my $v = $self->get($name);
    return 0 if !defined $v;
    return 0 if ref($v) eq 'ARRAY' ? !@$v : $v eq '';
    return 1;
}

sub directives {
    my ($self) = @_;
    my %out;
    $out{$_} = $self->get($_) for @{ $self->names() };
    return \%out;
}

# ---------------------------------------------------------------------------
# Modifica
# ---------------------------------------------------------------------------

sub _find_first {
    my ($self, $name) = @_;
    my $l = lc $name;
    my $i = 0;
    for my $e (@{ $self->{entries} }) {
        return $i if $e->{kind} eq 'directive' && $e->{name} eq $l;
        $i++;
    }
    return undef;
}

sub _rebuild_index {
    my ($self) = @_;
    $self->{_index} = {};
    for my $e (@{ $self->{entries} }) {
        push @{ $self->{_index}->{ $e->{name} } }, $e
            if $e->{kind} eq 'directive';
    }
    return 1;
}

sub set {
    my ($self, $name, $value, %opts) = @_;
    my $comment       = $opts{comment};
    my $insert_before = $opts{insert_before};
    my $force_single  = exists $opts{force_single} ? $opts{force_single} : 1;

    # Il NOME della direttiva segue la stessa regola del valore: un a capo
    # nel nome produce due righe distinte ("dir\nport" -> "dir" + "port 1"),
    # quindi anche questo e' un vettore di iniezione verso il file.
    # I nomi legittimi di redis.conf sono [a-z0-9-] (es. "maxmemory-policy",
    # "save", "user"); l'underscore e' accettato per compatibilita' con le
    # direttive ACL e i nomi generati internamente.
    if (!defined $name || "$name" !~ /\A[A-Za-z][A-Za-z0-9_-]*\z/) {
        my $shown = defined $name ? "$name" : 'undef';
        $shown =~ s/([^\x20-\x7e])/sprintf("\\x%02x",ord($1))/ge;
        die "nome di direttiva non valido: [$shown]\n";
    }

    # Un valore con un a capo INIETTA una direttiva arbitraria nel file:
    #   set('requirepass', "abc\ndir /etc")   produce
    #   requirepass abc
    #   dir /etc
    # Il valore arriva da PUT /instances/{name}/config (campo directives),
    # quindi e' input utente. Un a capo non e' mai legittimo in una
    # direttiva redis.conf: va rifiutato, non "sanificato" (sanificare
    # cambierebbe silenziosamente la configurazione scritta).
    if (defined $value && !ref $value && "$value" =~ /[\r\n]/) {
        die "valore non valido per '$name': contiene un a capo\n";
    }
    # Stessa ragione per i caratteri di controllo: non compaiono in nessuna
    # direttiva legittima e possono alterare l'interpretazione del file.
    if (defined $value && !ref $value && "$value" =~ /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/) {
        die "valore non valido per '$name': contiene caratteri di controllo\n";
    }

    my $lname = lc $name;
    my $hits  = $self->{_index}->{$lname} // [];
    $value = "$value";

    # valore vuoto esplicito: va serializzato quotato
    $value = '""' if $value eq '';

    if (@$hits) {
        my $entry = $hits->[0];
        # indentazione iniziale della riga originale
        my ($indent) = $entry->{raw} =~ /^(\s*)/;
        my $new_raw = "$indent$entry->{name} $value";
        $new_raw .= "   # $comment" if $comment;
        $entry->{raw}  = $new_raw;
        my ($args, $err) = split_args($new_raw, $entry->{line_no});
        die $err if defined $err;
        $entry->{args} = $args;

        if ($force_single && @$hits > 1) {
            my @killed = @{ $hits }[1 .. $#$hits];
            my @kept;
            for my $e (@{ $self->{entries} }) {
                my $is_extra = 0;
                for my $x (@killed) { $is_extra = 1 if $x == $e; }
                push @kept, $e if !$is_extra;
            }
            $self->{entries} = \@kept;
        }
        $self->_rebuild_index();
        return $entry;
    }

    # nuova direttiva
    my $new_raw = "$lname $value";
    $new_raw .= "   # $comment" if $comment;
    my ($args, $err) = split_args($new_raw, 0);
    die $err if defined $err;
    my $entry = { kind => 'directive', name => $lname, args => $args,
                  raw => $new_raw, line_no => 0 };

    if ($insert_before) {
        my $idx = $self->_find_first($insert_before);
        if (defined $idx) {
            splice(@{ $self->{entries} }, $idx, 0, $entry);
        } else {
            push @{ $self->{entries} }, $entry;
        }
    } else {
        push @{ $self->{entries} }, $entry;
    }
    $self->_rebuild_index();
    return $entry;
}

sub delete {
    my ($self, $name) = @_;
    my $lname = lc $name;
    my $targets = $self->{_index}->{$lname} // [];
    my %rm = map { $_ => 1 } @$targets;
    my $removed = 0;
    my @kept;
    for my $e (@{ $self->{entries} }) {
        if ($e->{kind} eq 'directive' && $e->{name} eq $lname) {
            $removed++;
            next;
        }
        push @kept, $e;
    }
    $self->{entries} = \@kept;
    $self->_rebuild_index();
    return $removed;
}

sub add_comment {
    my ($self, $text) = @_;
    my $e = { kind => 'comment', name => undef, args => undef,
              raw => "# $text", line_no => 0 };
    push @{ $self->{entries} }, $e;
    return $e;
}

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

sub text {
    my ($self) = @_;
    return join("\n", map { $_->{raw} } @{ $self->{entries} }) . "\n";
}

sub save {
    my ($self, $path) = @_;
    $path = $self->{path} if !defined $path;
    die "nessun percorso di salvataggio\n" if !$path;
    # Stesso motivo di load(): il layer :encoding esegue un require che sotto
    # il taint mode di pveproxy fallisce ("Insecure dependency in require").
    # La scrittura sarebbe quindi impossibile dalla GUI.
    open(my $fh, '>', $path)
        or die "impossibile scrivere $path: $!\n";
    binmode($fh);
    print {$fh} $self->text();
    close($fh) or die "chiusura $path fallita: $!\n";
    return 1;
}

# Vista strutturata per la GUI: direttive, commenti, custom.
sub dict_view {
    my ($self) = @_;
    my @out;
    for my $e (@{ $self->{entries} }) {
        if ($e->{kind} eq 'directive') {
            push @out, { kind => 'directive', name => $e->{name},
                         value => join(' ', @{ $e->{args} }),
                         line => $e->{line_no} };
        } else {
            push @out, { kind => $e->{kind}, raw => $e->{raw},
                         line => $e->{line_no} };
        }
    }
    return \@out;
}

1;
