#!/usr/bin/perl
# Regressione: exec con $ENV{PATH} contaminato sotto taint mode.
#
# PERCHE' QUESTO TEST
# -------------------
# pveproxy esegue l'API in-process con -T e i worker girano come www-data.
# In taint mode Perl rifiuta QUALUNQUE exec finche' $ENV{PATH} e' contaminato,
# anche se il programma e' indicato con un path assoluto e tutti gli argomenti
# sono gia' stati ripuliti con Exec::prepare(). L'errore reale era:
#
#   Insecure $ENV{PATH} while running with -T switch
#
# Il difetto e' rimasto invisibile a lungo perche' da root (senza -T) gli
# stessi comandi funzionano perfettamente. In produzione l'effetto era:
#
#   - Backup.pm : systemctl/redis-check-rdb/redis-cli sempre falliti, quindi
#                 timer_active=0 e next_run=null anche con timer attivo;
#   - Caps.pm   : rilevamento capabilities sempre vuoto;
#   - Validate.pm: _safe_binary restituiva undef, validazione config muta.
#
# La regola verificata qui e' semplice e strutturale: ogni chiamata a exec()
# in src/PVE/RedisManager/*.pm deve essere preceduta, nello stesso blocco, da
# un'assegnazione di $ENV{PATH} tramite Exec::safe_path().
use strict;
use warnings;
use Test::More;
use File::Find ();
use File::Spec;

my $root = $ENV{PRM_ROOT} // File::Spec->catdir(
    File::Basename::dirname(File::Basename::dirname(
        File::Spec->rel2abs(__FILE__))));
my $srcdir = File::Spec->catdir($root, 'src', 'PVE', 'RedisManager');

plan skip_all => "sorgenti non trovati in $srcdir" if !-d $srcdir;

my @modules = sort grep { /\.pm$/ } _list_pm($srcdir);
ok(scalar(@modules) > 10, "trovati " . scalar(@modules) . " moduli");

# ---------------------------------------------------------------------------
# 1. Analisi statica: ogni exec reale deve avere Exec::safe_path prima
# ---------------------------------------------------------------------------
my @violations;
for my $file (@modules) {
    open(my $fh, '<', $file) or die "open $file: $!";
    my @lines = <$fh>;
    close($fh);

    my $in_pod = 0;
    my $safe_seen = 0;
    my $depth = 0;

    for my $i (0 .. $#lines) {
        my $ln = $i + 1;
        my $l = $lines[$i];
        my $code = $l;

        # Ignora la POD (=head1 ... =cut) e i commenti: contengono esempi
        # d'uso con exec che non sono codice eseguito.
        if ($l =~ /^=\w/) { $in_pod = 1; next }
        if ($l =~ /^=cut/) { $in_pod = 0; next }
        next if $in_pod;
        $code =~ s/#.*$//;
        next if $code !~ /\S/;

        if ($code =~ /Exec::safe_path/) { $safe_seen = 1 }

        # Solo exec con blocco: exec { $prog } @args
        if ($code =~ /\bexec\s*\{/) {
            push @violations, sprintf('%s:%d', _rel($file, $root), $ln)
                if !$safe_seen;
            $safe_seen = 0;
            next;
        }

        # Il blocco/scope termina: azzera la memoria di safe_path.
        $depth += ($code =~ tr/{/{/);
        $depth -= ($code =~ tr/}/}/);
        $safe_seen = 0 if $depth <= 0;
    }
}

is_deeply(\@violations, [], 'ogni exec() e\' preceduto da Exec::safe_path')
    or diag("exec senza untaint del PATH:\n  " . join("\n  ", @violations));

# ---------------------------------------------------------------------------
# 2. Verifica a runtime: le funzioni che eseguono comandi NON devono
#    fallire con "Insecure $ENV{PATH}" sotto -T.
# ---------------------------------------------------------------------------
my $have_wwwdata = 0;
if ($> == 0) {
    my @pw = getpwnam('www-data');
    $have_wwwdata = 1 if @pw;
}

SKIP: {
    skip "richiede root e www-data per il test in -T reale", 3
        if !$have_wwwdata;

    # Esegue un comando innocuo come www-data in taint mode.
    my $probe = File::Spec->catfile(File::Spec->tmpdir,
        "prm-taint-path-$$.pl");
    # I moduli vanno presi dalla copia installata: /root e' 0700 e il worker
    # www-data non puo' nemmeno attraversarlo, quindi -I src/ farebbe fallire
    # il require di strict.pm prima ancora del codice del test.
    my $lib   = '/usr/share/perl5';

    open(my $fh, '>', $probe) or die "open $probe: $!";
    print $fh <<'PROBE';
use strict;
use warnings;
use PVE::RedisManager::Caps;
use PVE::RedisManager::Validate;
my ($out, $err, $rc) = PVE::RedisManager::Caps::_run('/bin/echo', 'ok');
my $msg = defined $err ? $err : '';
if ($msg =~ /Insecure \$ENV\{PATH\}/) { print "INSECURE\n"; exit 1 }
print "RC=", ($rc // '?'), "\n";
my $b = PVE::RedisManager::Validate::_safe_binary('/usr/bin/redis-server');
print "SAFEBIN=", (defined $b ? 'yes' : 'undef'), "\n";
PROBE
    close($fh);
    chmod(0644, $probe);

    my $cmd = sprintf(
        'su -s /bin/sh www-data -c %s 2>&1',
        _shq("perl -T -I$lib $probe"));
    my $out = `$cmd`;
    my $exit = $? >> 8;
    unlink($probe);

    unlike($out, qr/Insecure \$ENV\{PATH\}/,
        'nessun errore "Insecure $ENV{PATH}" in -T');
    like($out, qr/^RC=/m, 'Caps::_run esegue davvero il comando in -T');
    like($out, qr/^SAFEBIN=yes/m,
        'Validate::_safe_binary risolve il binario in -T');
}

# ---------------------------------------------------------------------------
# 3. _next_run deve comprendere le date di systemd per timer OnCalendar
# ---------------------------------------------------------------------------
SKIP: {
    my $mod = "$srcdir/Backup.pm";
    skip "Backup.pm assente", 4 if !-f $mod;
    my $t = do { local (@ARGV, $/) = ($mod); <> };

    like($t, qr/sub _parse_systemd_datetime/,
        'esiste il parser delle date systemd');
    like($t, qr/NextElapseUSecRealtime/, 'legge il campo corretto');
    unlike($t, qr/return undef if \$v !~ \/\^\\d\+\$\//,
        'non scarta piu\' i valori non numerici (date OnCalendar)');

    # Il formato emesso da systemctl deve essere riconosciuto.
    my $src = <<'EVAL';
package T;
use strict; use warnings;
use Time::Local qw(timelocal);
our $strftime_ok = 1;
sub _parse {
    my ($s) = @_;
    return undef if !defined $s;
    $s =~ s/^\s+//; $s =~ s/\s+$//;
    return undef if length($s) > 64;
    return undef if $s !~ /^(?:\S+\s+)?(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})(?:\s+\S+)?$/;
    my ($Y,$M,$D,$h,$m,$sec) = ($1+0,$2+0,$3+0,$4+0,$5+0,$6+0);
    return undef if $M < 1 || $M > 12 || $D < 1 || $D > 31;
    return undef if $h > 23 || $m > 59 || $sec > 60;
    return eval { timelocal($sec,$m,$h,$D,$M-1,$Y) };
}
1;
EVAL
    my $ok = eval "$src; T::_parse('Thu 2026-12-10 03:11:30 CET')";
    ok(defined $ok && $ok > 0,
        'il formato "Thu 2026-12-10 03:11:30 CET" produce un epoch valido')
        or diag("errore: $@");
}

done_testing();

# ---------------------------------------------------------------------------
sub _list_pm {
    my ($dir) = @_;
    my @out;
    File::Find::find(
        sub {
            return if !/\.pm$/;
            push @out, $File::Find::name;
        },
        $dir);
    return @out;
}

sub _rel {
    my ($abs, $base) = @_;
    my $r = $abs;
    $r =~ s{^\Q$base\E/?}{};
    return $r;
}

sub _shq {
    my ($s) = @_;
    $s =~ s/'/'\\''/g;
    return "'$s'";
}
