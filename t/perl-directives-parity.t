#!/usr/bin/perl
# Parità Directives: Perl vs Python sull'intero catalogo.
#
# I caratteri accentati hanno rappresentazioni diverse nei due linguaggi
# (uXXXX in Python, byte UTF-8 in Perl). Per confrontare in modo affidabile
# si confronta l'MD5 dei byte UTF-8, indipendente dalla forma sorgente.
use strict;
use warnings;
use Test::More;
use lib 'src';
use Digest::MD5 qw(md5_hex);

no warnings 'once';

require PVE::RedisManager::Directives;

# Esegue un'istruzione Python che assegna `v` e ne restituisce l'MD5 UTF-8.
sub pymd5 {
    my ($stmt) = @_;
    my $py = `./venv/bin/python -c "
import sys, hashlib
sys.path.insert(0,'.')
$stmt
sys.stdout.write(hashlib.md5(v.encode('utf-8')).hexdigest())
"`;
    chomp $py;
    return $py;
}

# MD5 dei byte UTF-8 di una stringa Perl.
sub perld5 {
    my ($v) = @_;
    return md5_hex('') if !defined $v;
    my $b = "$v";
    utf8::encode($b) if utf8::is_utf8($b);
    return md5_hex($b);
}

my %D = map { $_ => 1 } keys %PVE::RedisManager::Directives::DESCRIPTIONS;
$D{$_} = 1 for keys %PVE::RedisManager::Directives::ENUMS;
$D{$_} = 1 for keys %PVE::RedisManager::Directives::RESTART_RECOMMENDED;
$D{ $_->{name} } = 1 for @PVE::RedisManager::Directives::MIGRATIONS;
my @names = sort keys %D;

ok(scalar(@names) > 150, 'catalogo ampio: ' . scalar(@names) . ' direttive');

my @synthetic = qw(tls-ca-cert-file cluster-config-file module-load
                   pubsub-channels functions-list bgsave unknown-thing
                   latency-tracking-info-percentiles aclfile daemonize port);
my @probe = (@names, @synthetic);

# ---------------------------------------------------------------------------
# section_for
# ---------------------------------------------------------------------------
my ($sec_mismatch, $sec_checked) = (0, 0);
for my $n (@probe) {
    $sec_checked++;
    my $perl = PVE::RedisManager::Directives::section_for($n);
    my $py = pymd5("from prm.directives import section_for\nv = section_for('$n')");
    if (perld5($perl) ne $py) {
        $sec_mismatch++;
        diag("section_for MISM at $n (perl=$perl)") if $sec_mismatch <= 5;
    }
}
is($sec_mismatch, 0, "section_for identico su $sec_checked direttive");

# ---------------------------------------------------------------------------
# enum_for
# ---------------------------------------------------------------------------
my ($enum_mismatch, $enum_checked) = (0, 0);
for my $n (@probe) {
    $enum_checked++;
    my $perl = PVE::RedisManager::Directives::enum_for($n);
    my $py = pymd5("from prm.directives import enum_for\n"
                 . "e = enum_for('$n')\n"
                 . "v = ','.join(e) if e else 'NONE'");
    my $perl_s = $perl ? join(',', @$perl) : 'NONE';
    if (perld5($perl_s) ne $py) {
        $enum_mismatch++;
        diag("enum_for MISM at $n (perl=$perl_s)") if $enum_mismatch <= 5;
    }
}
is($enum_mismatch, 0, "enum_for identico su $enum_checked direttive");

# ---------------------------------------------------------------------------
# description_for
# ---------------------------------------------------------------------------
my ($desc_mismatch, $desc_checked) = (0, 0);
for my $n (@probe) {
    $desc_checked++;
    my $perl = PVE::RedisManager::Directives::description_for($n);
    my $py = pymd5("from prm.directives import description_for\n"
                 . "d = description_for('$n')\n"
                 . "v = d if d is not None else '__NONE__'");
    my $perl_s = defined $perl ? $perl : '__NONE__';
    if (perld5($perl_s) ne $py) {
        $desc_mismatch++;
        diag("description_for MISM at $n") if $desc_mismatch <= 5;
    }
}
is($desc_mismatch, 0, "description_for identico su $desc_checked direttive");

# ---------------------------------------------------------------------------
# migrate_hint
# ---------------------------------------------------------------------------
my ($mig_mismatch, $mig_checked) = (0, 0);
for my $n (@probe) {
    $mig_checked++;
    my $perl = PVE::RedisManager::Directives::migrate_hint($n);
    my $perl_s = '';
    if ($perl) {
        $perl_s = join('|', map { "$_=" . ($perl->{$_} // '') }
                            qw(kind name to since note from));
    }
    my $py = pymd5("from prm.directives import migrate_hint\n"
                 . "m = migrate_hint('$n')\n"
                 . "v = '' if not m else '|'.join(k+'='+str(m.get(k) or '') "
                 . "for k in ['kind','name','to','since','note','from'])");
    if (perld5($perl_s) ne $py) {
        $mig_mismatch++;
        diag("migrate_hint MISM at $n (perl=$perl_s)") if $mig_mismatch <= 5;
    }
}
is($mig_mismatch, 0, "migrate_hint identico su $mig_checked direttive");

# ---------------------------------------------------------------------------
# infer_type
# ---------------------------------------------------------------------------
my @type_cases = (
    ['maxmemory', '1073741824'], ['maxmemory', '2gb'],
    ['appendonly', 'yes'], ['appendonly', 'no'],
    ['save', '900 1'], ['bind', '127.0.0.1'],
    ['maxclients', '10000'], ['lua-time-limit', '5000'],
    ['repl-timeout', '60'], ['slowlog-log-slower-than', '10000'],
    ['maxmemory-policy', 'noeviction'], ['loglevel', 'notice'],
    ['tls-port', '0'], ['port', '6400'],
    ['timeout', '0'], ['latency-tracking', 'yes'],
    ['client-output-buffer-limit', 'normal 0 0 0'],
    ['proto-max-bulk-len', '536870912'], ['list-max-listpack-size', '-2'],
    ['unixsocket', '/run/redis.sock'], ['hash-max-listpack-entries', '128'],
);

my $type_mismatch = 0;
for my $c (@type_cases) {
    my $perl = PVE::RedisManager::Directives::infer_type(@$c);
    my $py = pymd5("from prm.directives import infer_type\n"
                 . "v = infer_type('$c->[0]', '$c->[1]')");
    if (perld5($perl) ne $py) {
        $type_mismatch++;
        diag("infer_type MISM {$c->[0]} perl=$perl");
    }
}
is($type_mismatch, 0, 'infer_type identico su ' . scalar(@type_cases) . ' casi');

# ---------------------------------------------------------------------------
# Struttura complessiva del catalogo
# ---------------------------------------------------------------------------
my $ov = PVE::RedisManager::Directives::save_overlay();
is(scalar(keys %{ $ov->{sections} }), 24, 'overlay: 24 sezioni');
is(scalar(@{ $ov->{migrations} }), 22, 'overlay: 22 migrazioni');
is(scalar(@{ $ov->{restart_recommended} }), 11, 'overlay: 11 restart_recommended');
is(scalar(keys %{ $ov->{descriptions} }), 134, 'overlay: 134 descrizioni');

done_testing();
