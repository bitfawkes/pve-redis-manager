package PVE::RedisManager::Exec;

# Esecuzione di processi esterni compatibile con il taint mode di Perl.
#
# PERCHE' QUESTO MODULO ESISTE
# ---------------------------
# pveproxy gira con -T (taint mode). Quando uno dei moduli esegue
#   exec { $cmd } ($cmd, @args)
# con $cmd proveniente da %ENV (es. PATH), da un file o da input utente,
# Perl aborta con:
#   "Insecure dependency in exec while running with -T switch"
# e il comando NON parte. In GUI questo si manifesta come liste vuote
# (es. "Istanze: 0") ed errori 400 generici.
#
# COSA FA UNTAINT_ARG
# -------------------
# Valida un argomento contro una lista bianca di caratteri e lo rende
# "untainted" tramite una cattura regex. Se l'argomento contiene qualcosa
# di inatteso viene rifiutato (die), quindi NON si apre un buco di
# sicurezza: si accettano solo stringhe che hanno gia' la forma legittima
# di un percorso, di un'opzione o di un valore numerico.
#
# NOTA: la cattura regex non e' un bypass, e' il meccanismo documentato da
# perlsec per dichiarare "questo dato e' stato validato".

use strict;
use warnings;

# Caratteri ammessi: tutto cio' che compare in un percorso POSIX, in
# un'opzione a riga di comando, in un nome di unit systemd o in un
# indirizzo/porta. Niente newline, niente metacaratteri di shell
# (non usiamo mai la shell, ma li escludiamo comunque).
# Oltre ai caratteri di percorso/opzione servono anche ${...} (pattern di
# dpkg-query, es. -f=${Version}), ~ (versioni Debian) e * ? per i glob di
# systemd. Restano esclusi i metacaratteri di shell veri e propri
# (; | & ` $ ( ) < > \n) che qui non sono mai legittimi.
# Il '$' NON e' ammesso in generale (metacarattere di shell). E' accettata
# solo la forma ${Nome} usata dai pattern di dpkg-query (es. -f=${Version}).
my $SAFE_CHARS = qr{\A((?:[A-Za-z0-9_\-.\/:=,+@%\[\]{}~*?]|\$\{[A-Za-z0-9_]+\})+)\z};

# Interpreti di linguaggi: per questi binari l'argomento e' un PROGRAMMA,
# quindi ammette spazi, parentesi, virgolette e '$'. Non c'e' alcun rischio di
# shell injection perche' exec riceve sempre una lista di argomenti e non
# passa mai da /bin/sh: il testo arriva all'interprete come singolo argv.
# L'elenco e' chiuso e deliberatamente corto: nessun comando di sistema
# accetta questa forma.
# NOTA: bash/sh/dash NON sono nell'elenco. '-c' su una shell eseguirebbe
# davvero una riga di comando, annullando il vantaggio di non usare la shell:
# un argomento come "echo a; rm -rf /" diventerebbe eseguibile. Le shell
# restano quindi soggette alla regola stretta, che rifiuta ';', '|', '$'.
my %INTERPRETER = (
    'perl'  => 1,
    'python3' => 1,
    'python' => 1,
    'awk' => 1,
);

# Testo di programma per un interprete: tutto tranne i caratteri di controllo
# e il backtick (che resta inutile e potenzialmente pericoloso).
my $PROGRAM_CHARS = qr{\A([^\x00-\x1f\x7f`]+)\z};

sub untaint_program {
    my ($v) = @_;
    return undef if !defined $v;
    my $s = "$v";
    return undef if $s !~ $PROGRAM_CHARS;
    return $1;
}

# Vero se il percorso appartiene a un interprete noto.
sub is_interpreter {
    my ($bin) = @_;
    return 0 if !defined $bin;
    my ($base) = $bin =~ m{([^/]+)\z};
    return 0 if !defined $base;
    return $INTERPRETER{$base} ? 1 : 0;
}

sub untaint_arg {
    my ($v) = @_;
    return undef if !defined $v;
    my $s = "$v";
    if ($s =~ $SAFE_CHARS) {
        # La cattura produce una copia non contaminata.
        my $clean = $1;
        return $clean;
    }
    my $shown = $s;
    $shown =~ s/([^\x20-\x7e])/sprintf("\\x%02x",ord($1))/ge;
    die "argomento non valido per l'esecuzione di un comando: [$shown]\n";
}

# Rende sicuro il PATH e lo restituisce gia' validato.
# Accetta solo la forma "dir:dir:..." con caratteri di percorso.
sub safe_path {
    my ($path) = @_;
    my @dirs;
    if (defined $path && $path ne '') {
        for my $d (split(/:/, $path)) {
            next if $d eq '';
            next if $d !~ m{\A(/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*)\z};
            push @dirs, $1;   # $1 = cattura non contaminata
        }
    }
    # Percorsi standard SEMPRE presenti e sicuri (literal, mai contaminati).
    push @dirs, qw(/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin);
    my %seen;
    my @uniq = grep { !$seen{$_}++ } @dirs;
    # join() su elementi gia' non contaminati produce una stringa sicura,
    # ma la cattura finale lo rende esplicito e verificabile.
    my $out = join(':', @uniq);
    $out =~ m{\A(/[A-Za-z0-9_.\-/:]+)\z} or die "PATH non valido\n";
    return $1;
}

# Prepara (@cmd, @args) per exec in modo taint-safe.
# Restituisce la lista gia' validata; in contesto di errore fa die.
#
# Se il comando e' un interprete noto, tutti gli argomenti successivi sono
# trattati come codice sorgente e validati con la regola piu' permissiva.
# Per ogni altro comando vale la regola stretta: solo caratteri di percorso,
# opzione o valore. Non esiste un caso in cui un argomento non validato
# arrivi a exec.
sub prepare {
    my @argv = @_;
    die "comando assente\n" if !@argv;
    my @clean;
    my $interp = is_interpreter($argv[0]);
    push @clean, untaint_arg($argv[0]);
    # Il testo di programma e' ammesso solo subito dopo un flag di esecuzione:
    # -e/-E per perl, -c per python. Altrove vale la regola stretta.
    my $expect_program = 0;
    for my $i (1 .. $#argv) {
        my $a = $argv[$i];
        if ($interp && $expect_program) {
            my $p = untaint_program($a);
            die "programma non valido\n" if !defined $p;
            push @clean, $p;
            $expect_program = 0;
            next;
        }
        push @clean, untaint_arg($a);
        if ($interp && defined $a && $a =~ m{\A-(?:e|E|c)\z}) {
            $expect_program = 1;
        }
    }
    die "opzione di esecuzione senza programma\n" if $expect_program;
    return @clean;
}

1;

__END__

=head1 NAME

PVE::RedisManager::Exec - exec() compatibile con il taint mode di PVE

=head1 SYNOPSIS

    use PVE::RedisManager::Exec;

    my @cmd = PVE::RedisManager::Exec::prepare($bin, '-p', $port, 'INFO');
    exec { $cmd[0] } @cmd;

=head1 DESCRIPTION

I daemon di Proxmox girano con C<-T>. Questo modulo valida ogni argomento
prima dell'esecuzione, evitando l'errore "Insecure dependency in exec".

=head1 SECURITY

C<untaint_arg> accetta solo caratteri presenti in percorsi e opzioni POSIX.
Qualsiasi altro carattere provoca C<die> e il comando non viene eseguito.
La shell non viene mai usata: C<exec> riceve sempre una lista di argomenti.

=cut
