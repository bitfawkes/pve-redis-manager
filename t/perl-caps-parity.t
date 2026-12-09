#!/usr/bin/perl
# Parità Caps: Perl vs Python sui report di capacità reali.
use strict;
use warnings;
use Test::More;
use lib 'src';
use JSON::PP;
use Digest::MD5 qw(md5_hex);

no warnings 'once';

require PVE::RedisManager::Caps;
require PVE::RedisManager::Paths;

my $J = JSON::PP->new->canonical;

sub pymd5 {
    my ($stmt) = @_;
    my $py = `./venv/bin/python -c "
import sys, hashlib, json
sys.path.insert(0,'.')
$stmt
sys.stdout.write(hashlib.md5(v.encode('utf-8')).hexdigest())
"`;
    chomp $py;
    return $py;
}

sub perld5 {
    my ($v) = @_;
    my $b = defined $v ? "$v" : '';
    utf8::encode($b) if utf8::is_utf8($b);
    return md5_hex($b);
}

# ---------------------------------------------------------------------------
# parse_version
# ---------------------------------------------------------------------------
my @ver_cases = (
    'Redis server v=8.0.2 sha=00000000:0 malloc=jemalloc-5.3.0 bits=64 build=x',
    'Redis server v=7.2.4 sha=00000000:0',
    'Redis server v=6.0.16 sha=00000000',
    'v=8.0.2',
    'Redis 7.4.1',
    'garbage',
    '',
    'Redis server v=5.0.14 ',
);
for my $c (@ver_cases) {
    my $perl = PVE::RedisManager::Caps::parse_version($c);
    my $py = pymd5("from prm.caps import parse_version\nv = parse_version('''$c''')");
    is(perld5($perl), $py, "parse_version: " . substr($c, 0, 40));
}

# ---------------------------------------------------------------------------
# list_reports: confronto con Python
# ---------------------------------------------------------------------------
my $perl_list = PVE::RedisManager::Caps::list_reports();
my $py_list_raw = `./venv/bin/python -c "
import sys, json
sys.path.insert(0,'.')
from prm import caps
print(json.dumps(caps.list_reports(), sort_keys=True, separators=(',',':')))
"`;
chomp $py_list_raw;
# normalizzo: Python emette le chiavi in ordine, confronto canonico
# generated_at cambia a ogni rigenerazione dei report (capabilities/refresh):
# NON fa parte del contratto di parita' e viene escluso dal confronto, mentre
# restano confrontati versione, binario e numero di direttive.
my @perl_norm = map {
    { version => $_->{version}, binary => $_->{binary},
      directives => $_->{directives} }
} @$perl_list;
my @py_norm = map {
    { version => $_->{version}, binary => $_->{binary},
      directives => $_->{directives} }
} @{ $J->decode($py_list_raw) };
is($J->encode(\@perl_norm), $J->encode(\@py_norm),
   'list_reports identico a Python (escluso generated_at)');

SKIP: {
    skip 'nessun report di capacità', 6 if !@$perl_list;

    my $ver = $perl_list->[0]{version};

    # -----------------------------------------------------------------------
    # capabilities_for: confronto integrale
    # -----------------------------------------------------------------------
    my $perl_caps = PVE::RedisManager::Caps::capabilities_for($ver);
    ok(defined $perl_caps, "capabilities_for($ver) restituisce un report");
    is($perl_caps->{redis_version}, $ver, 'versione corretta');
    is(scalar(keys %{ $perl_caps->{directives} }), $perl_list->[0]{directives},
       'stesso numero di direttive del report');

    # ogni direttiva: sezione, descrizione, enum, migration, restart_recommended
    my ($mismatch, $checked) = (0, 0);
    for my $name (sort keys %{ $perl_caps->{directives} }) {
        $checked++;
        my $d = $perl_caps->{directives}->{$name};
        my $perl_s = join('|',
            $d->{section} // '',
            $d->{description} // '',
            ref($d->{enum}) ? join(',', @{ $d->{enum} }) : '',
            $d->{restart_recommended} ? 1 : 0,
            $d->{type} // '',
            $d->{hot} ? 1 : 0,
        );
        my $py = pymd5("from prm.caps import capabilities_for\n"
                     . "c = capabilities_for('$ver')\n"
                     . "d = c['directives']['$name']\n"
                     . "v = '|'.join([d.get('section') or '', d.get('description') or '',"
                     . " ','.join(d.get('enum') or []),"
                     . " '1' if d.get('restart_recommended') else '0',"
                     . " d.get('type') or '',"
                     . " '1' if d.get('hot') else '0'])");
        if (perld5($perl_s) ne $py) {
            $mismatch++;
            diag("caps MISM at $name (perl=$perl_s)") if $mismatch <= 5;
        }
    }
    is($mismatch, 0, "capabilities_for identico su $checked direttive");

    # migrazioni
    # le note contengono accenti: confronto per MD5 dei byte UTF-8
    my $perl_mig = '';
    for my $m (@{ $perl_caps->{migrations} }) {
        $perl_mig .= join('|', map { "$_=" . ($m->{$_} // '') }
                               qw(kind name to since note)) . "\n";
    }
    my $py_mig = pymd5("from prm.caps import capabilities_for\n"
                    . "ms = capabilities_for('$ver')['migrations']\n"
                    . "v = ''.join('|'.join(k+'='+str(m.get(k) or '') "
                    . "for k in ['kind','name','to','since','note'])+chr(10) "
                    . "for m in ms)");
    is(perld5($perl_mig), $py_mig, 'migrations identiche a Python');
}

# ---------------------------------------------------------------------------
# Regressione: nessuna istanza di calibrazione deve sopravvivere
# ---------------------------------------------------------------------------
# calibrate() avvia un redis-server temporaneo in daemonize. Se il processo
# viene interrotto prima del cleanup finale, l'istanza restava viva per sempre
# (verificati in produzione due orfani attivi da 14 ore). Il modulo ora tiene
# un elenco delle calibrazioni in corso e le chiude in END.
{
    local @PVE::RedisManager::Caps::CALIB_ACTIVE = ();
    local $PVE::RedisManager::Caps::CALIB_HOOKED = 1;
    ok(defined &PVE::RedisManager::Caps::_calib_cleanup_all,
       'esiste _calib_cleanup_all');

    # Istanza fittizia: viene chiusa e la directory rimossa.
    require File::Temp;
    my $dir = File::Temp::tempdir('prm-calib-test-XXXXXX', TMPDIR => 1,
                                  CLEANUP => 0);
    # porta volutamente chiusa: _cli fallisce ma il cleanup non deve morire
    push @PVE::RedisManager::Caps::CALIB_ACTIVE, { port => 1, workdir => $dir };
    my $ok = eval { PVE::RedisManager::Caps::_calib_cleanup_all(); 1 };
    ok($ok, 'cleanup non muore se lo shutdown fallisce');
    ok(!-d $dir, 'directory di calibrazione rimossa');
    is(scalar(@PVE::RedisManager::Caps::CALIB_ACTIVE), 0,
       'elenco delle calibrazioni svuotato');

    # Il codice deve registrare l'istanza PRIMA di avviarla, altrimenti una
    # morte precoce la lascerebbe orfana.
    my $src = do { local (@ARGV, $/) = ('src/PVE/RedisManager/Caps.pm'); <> };
    like($src, qr/push \@CALIB_ACTIVE/, 'calibrate registra l\'istanza');
    like($src, qr/^END \{ _calib_cleanup_all\(\) \}/m,
         'cleanup registrato in END (eseguito a ogni uscita)');
}

done_testing();
