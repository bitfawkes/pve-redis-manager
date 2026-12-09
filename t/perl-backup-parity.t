#!/usr/bin/perl
# Parità Perl <-> Python per PVE::RedisManager::Backup
#
# Copre: now/seq, LAST_BACKUP (scrittura/lettura/convalida/orfani),
# list_backups, get_backup, verify_backup, parse_acl_users,
# validate_policy, _valid_calendar_spec, _render_timer_units,
# _trim_backups, _version_parts/_cmp_version_parts, _copy_files,
# preview_restore (compatibilità e F-005b), guard sulle mutazioni.
#
# Tutto su file system temporaneo: nessun accesso a Redis reale.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path remove_tree);
use File::Copy qw(copy);
use JSON::PP;

use lib 'src';

my $tmp = tempdir(CLEANUP => 1);
$ENV{PRM_HOME} = $tmp;

require PVE::RedisManager::Paths;
PVE::RedisManager::Paths::ensure_dirs();
require PVE::RedisManager::Backup;


sub wf {
    my ($path, $data) = @_;
    my $dir = $path;
    $dir =~ s{/[^/]+$}{};
    make_path($dir) if $dir ne '' && !-d $dir;
    open(my $fh, '>', $path) or die "write $path: $!";
    print {$fh} $data;
    close($fh);
}

sub clean_backups {
    my $root = PVE::RedisManager::Paths::backup_dir();
    remove_tree($root, { error => \my $e }) if -d $root;
    make_path($root);
    my $lb = PVE::RedisManager::Paths::last_backup_file();
    unlink($lb) if -e $lb;
}

sub rf {
    my ($path) = @_;
    open(my $fh, '<', $path) or return undef;
    local $/ = undef;
    my $d = <$fh>;
    close($fh);
    return $d;
}

# ------------------------------------------------------------------ now/seq
{
    my $s = PVE::RedisManager::Backup::seq();
    like($s, qr/^\d{8}-\d{6}-[0-9a-f]{6}$/, 'seq(): formato come Python');
    is(length($s), 22, 'seq(): lunghezza 22');
    isnt(PVE::RedisManager::Backup::seq(), $s, 'seq(): suffisso casuale');

    like(PVE::RedisManager::Backup::now(), qr/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/, 'now(): ISO8601');
}

# --------------------------------------------------------------- _sha256
{
    my $p = "$tmp/h.txt";
    wf($p, "abc");
    is(PVE::RedisManager::Backup::_sha256($p),
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
        '_sha256: vettore noto (abc)');
}

# ---------------------------------------------------------- LAST_BACKUP
{
    clean_backups();
    my $root = PVE::RedisManager::Paths::backup_dir();
    make_path("$root/inst1/b001");

    my $rel = PVE::RedisManager::Backup::write_last_backup('inst1', 'b001');
    is($rel, 'backups/inst1/b001', 'write_last_backup: percorso relativo');
    is(rf(PVE::RedisManager::Paths::last_backup_file()), "backups/inst1/b001\n",
        'write_last_backup: contenuto file');

    my $mode = (stat(PVE::RedisManager::Paths::last_backup_file()))[2] & 07777;
    is($mode, 0600, 'write_last_backup: permessi 0600');

    my $cur = PVE::RedisManager::Backup::read_last_backup();
    is($cur->{instance}, 'inst1', 'read_last_backup: istanza');
    is($cur->{id}, 'b001', 'read_last_backup: id');
    is($cur->{path}, 'backups/inst1/b001', 'read_last_backup: path');

    # backup inesistente => errore
    my $ok = eval { PVE::RedisManager::Backup::write_last_backup('inst1', 'nope'); 1 };
    ok(!$ok, 'write_last_backup: rifiuta backup inesistente');
    like($@, qr/LAST_BACKUP non aggiornato/, 'write_last_backup: messaggio chiaro');

    # clear solo se corrisponde
    is(PVE::RedisManager::Backup::clear_last_backup_if('inst1', 'altro'), 0, 'clear: non corrisponde -> 0');
    ok(defined PVE::RedisManager::Backup::read_last_backup(), 'clear: puntatore ancora presente');
    is(PVE::RedisManager::Backup::clear_last_backup_if('inst1', 'b001'), 1, 'clear: corrisponde -> 1');
    is(PVE::RedisManager::Backup::read_last_backup(), undef, 'clear: puntatore rimosso');
}

# ------------------------------------- read_last_backup: percorsi non validi
{
    my $f = PVE::RedisManager::Paths::last_backup_file();
    for my $bad ( '../etc/passwd', '/etc/passwd', 'backups', 'altrove/x/y',
                  '', 'backups/inst_assente/b9' ) {
        wf($f, "$bad\n");
        is(PVE::RedisManager::Backup::read_last_backup(), undef, "read_last_backup: rifiuta '$bad'");
    }
    unlink($f);
    is(PVE::RedisManager::Backup::read_last_backup(), undef, 'read_last_backup: file assente -> undef');
}

# ------------------------------------------------------------- list_backups
{
    clean_backups();
    my $root = PVE::RedisManager::Paths::backup_dir();
    remove_tree($root, { error => \my $e1 }) if -d $root;
    make_path("$root/a/b1");
    make_path("$root/a/b2");
    make_path("$root/b/b3");

    my %meta = (
        'a/b1' => { created => '2026-01-01T00:00:00', mode => 'full',
                    redis_version => '8.0.2', comment => 'primo',
                    files => { 'dump.rdb' => { size => 100, sha256 => 'x' },
                               'redis.conf' => { size => 20, sha256 => 'y' } },
                    integrity => { ok => JSON::PP::true } },
        'a/b2' => { created => '2026-01-02T00:00:00', mode => 'rdb',
                    files => { 'dump.rdb' => { size => 50, sha256 => 'z' } },
                    integrity => { ok => JSON::PP::false } },
        'b/b3' => { created => '2026-01-03T00:00:00', mode => 'aof' },
    );
    for my $k (keys %meta) {
        wf("$root/$k/meta.json", JSON::PP->new->canonical->encode($meta{$k}));
    }

    my $all = PVE::RedisManager::Backup::list_backups();
    is(scalar @$all, 3, 'list_backups: 3 backup');
    is_deeply([ map { $_->{id} } @$all ], [ 'b1', 'b2', 'b3' ],
        'list_backups: ordinati per istanza/id');

    my ($b1) = grep { $_->{id} eq 'b1' } @$all;
    is($b1->{size}, 120, 'list_backups: size e\' la somma dei file');
    is_deeply($b1->{files}, [ 'dump.rdb', 'redis.conf' ], 'list_backups: files ordinati');
    ok($b1->{verified}, 'list_backups: verified letto da integrity.ok');
    is($b1->{comment}, 'primo', 'list_backups: comment');

    my ($b2) = grep { $_->{id} eq 'b2' } @$all;
    ok(!$b2->{verified}, 'list_backups: integrity.ok false -> verified false');
    is($b2->{comment}, '', 'list_backups: comment assente -> stringa vuota');

    my ($b3) = grep { $_->{id} eq 'b3' } @$all;
    is($b3->{size}, 0, 'list_backups: meta senza files -> size 0');

    my $only = PVE::RedisManager::Backup::list_backups('a');
    is(scalar @$only, 2, 'list_backups(istanza): filtra');
}

# --------------------------------------------------------------- get_backup
{
    my ($bd, $meta) = PVE::RedisManager::Backup::get_backup('a', 'b1');
    ok(-d $bd, 'get_backup: directory');
    is($meta->{mode}, 'full', 'get_backup: meta letto');

    my $ok = eval { PVE::RedisManager::Backup::get_backup('a', 'inesistente'); 1 };
    ok(!$ok, 'get_backup assente: lancia');
    like($@, qr/backup 'inesistente' non trovato per 'a'/,
        'get_backup: messaggio come Python');
}

# ------------------------------------------------------------ verify_backup
{
    clean_backups();
    my $root = PVE::RedisManager::Paths::backup_dir();
    make_path("$root/v/v1");
    wf("$root/v/v1/dati.bin", "contenuto-rdb");
    my $sha = PVE::RedisManager::Backup::_sha256("$root/v/v1/dati.bin");
    wf("$root/v/v1/meta.json", JSON::PP->new->canonical->encode({
        files => { 'dati.bin' => { sha256 => $sha, size => 13 } },
    }));

    my $r = PVE::RedisManager::Backup::verify_backup('v', 'v1');
    ok($r->{ok} ? 1 : 0, 'verify_backup: hash corretto -> ok');
    ok($r->{files}{'dati.bin'}{ok}, 'verify_backup: file ok');
    is($r->{files}{'dati.bin'}{expected}, $sha, 'verify_backup: expected');

    # corruzione
    wf("$root/v/v1/dati.bin", "corrotto");
    my $r2 = PVE::RedisManager::Backup::verify_backup('v', 'v1');
    ok(!$r2->{ok} ? 1 : 0, 'verify_backup: hash errato -> not ok');
    ok(!$r2->{files}{'dati.bin'}{ok}, 'verify_backup: file not ok');

    # file mancante
    unlink("$root/v/v1/dati.bin");
    my $r3 = PVE::RedisManager::Backup::verify_backup('v', 'v1');
    ok(!$r3->{ok} ? 1 : 0, 'verify_backup: file mancante -> not ok');
    is($r3->{files}{'dati.bin'}{error}, 'file mancante',
        'verify_backup: errore esplicito');

    # verify_backup non deve MAI modificare i file (F-005)
    wf("$root/v/v1/dati.bin", "immutabile");
    my $before = PVE::RedisManager::Backup::_sha256("$root/v/v1/dati.bin");
    PVE::RedisManager::Backup::verify_backup('v', 'v1');
    is(PVE::RedisManager::Backup::_sha256("$root/v/v1/dati.bin"), $before,
        'verify_backup: non modifica i file (F-005)');
}

# --------------------------------------------------------- parse_acl_users
{
    my $acl = <<'ACL';
user default on #abc123 ~* \&* +\@all
user sse_ro on #deadbeef ~pve:* &pve:* -@all +get +info
user w101 on nopass ~w101:* &* +@read (+get ~a:* ~b:*)
user spento off >pass123 ~k:* +@all
user conhash on 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef ~h:* +get
# commento ignorato
ACL

    my $u = PVE::RedisManager::Backup::parse_acl_users($acl);
    is(scalar @$u, 4, 'parse_acl_users: default ignorato, 4 utenti');

    is_deeply([ map { $_->{name} } @$u ], [qw(sse_ro w101 spento conhash)],
        'parse_acl_users: nomi e ordine');

    my ($sse) = grep { $_->{name} eq 'sse_ro' } @$u;
    is($sse->{password}, 'deadbeef', 'parse_acl_users: hash #... riconosciuto');
    is_deeply($sse->{keys}, ['pve:*'], 'parse_acl_users: keys');
    is_deeply($sse->{channels}, ['pve:*'], 'parse_acl_users: channels');
    is($sse->{commands}, '-@all +get +info', 'parse_acl_users: comandi');
    ok($sse->{on}, 'parse_acl_users: on');

    my ($w) = grep { $_->{name} eq 'w101' } @$u;
    ok($w->{nopass}, 'parse_acl_users: nopass');
    is($w->{password}, undef, 'parse_acl_users: nopass senza password');
    is(scalar @{ $w->{selectors} }, 1, 'parse_acl_users: un selector');
    is_deeply($w->{selectors}[0]{keys}, [ 'a:*', 'b:*' ],
        'parse_acl_users: selector keys');
    is($w->{selectors}[0]{commands}, '+get', 'parse_acl_users: selector comandi');

    my ($off) = grep { $_->{name} eq 'spento' } @$u;
    ok(!$off->{on}, 'parse_acl_users: off riconosciuto');
    is($off->{password}, 'pass123', 'parse_acl_users: password >...');

    my ($h) = grep { $_->{name} eq 'conhash' } @$u;
    is($h->{password},
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        'parse_acl_users: hash SHA-256 nudo riconosciuto');

    is_deeply(PVE::RedisManager::Backup::parse_acl_users(''), [], 'parse_acl_users: vuoto -> []');
    is_deeply(PVE::RedisManager::Backup::parse_acl_users(q{user default on nopass ~* &* +@all} . "\n"), [],
        'parse_acl_users: solo default -> []');
}

# ---------------------------------------------------------- validate_policy
{
    my $r = PVE::RedisManager::Backup::validate_policy({});
    is($r->{frequency}, 'daily', 'validate_policy: default frequency');
    is($r->{mode}, 'full', 'validate_policy: default mode');
    is($r->{keep}, undef, 'validate_policy: default keep undef');
    ok(!$r->{enabled}, 'validate_policy: default enabled false');

    $r = PVE::RedisManager::Backup::validate_policy({ frequency => 'hourly', mode => 'rdb',
                               keep => 3, enabled => 1 });
    is($r->{frequency}, 'hourly', 'validate_policy: hourly');
    is($r->{mode}, 'rdb', 'validate_policy: rdb');
    is($r->{keep}, 3, 'validate_policy: keep');
    ok($r->{enabled}, 'validate_policy: enabled');

    # OnCalendar personalizzato valido
    for my $spec ('Mon..Fri *-*-* 22:00', '*-*-* *:0/15', '00:30', 'monthly') {
        my $ok = eval { PVE::RedisManager::Backup::validate_policy({ frequency => $spec }); 1 };
        ok($ok, "validate_policy: frequenza '$spec' accettata");
    }

    # rifiuti
    for my $bad ( [ { mode => 'boh' }, qr/modalita' backup 'boh' non valida/ ],
                  [ { frequency => 'boh' }, qr/frequenza 'boh' non valida/ ],
                  [ { keep => 0 },        qr/keep deve essere un intero 1-5000/ ],
                  [ { keep => 9999 },     qr/keep deve essere un intero 1-5000/ ],
                  [ { keep => 'x' },      qr/keep deve essere un intero 1-5000/ ] ) {
        my ($spec, $re) = @$bad;
        my $ok = eval { PVE::RedisManager::Backup::validate_policy($spec); 1 };
        ok(!$ok, 'validate_policy: rifiuta ' . join(',', map { "$_=$spec->{$_}" } keys %$spec));
        like($@, $re, 'validate_policy: messaggio atteso');
    }
}

# ------------------------------------------ validate_policy: merge parziale
# Regressione: un aggiornamento PARZIALE non deve azzerare i campi omessi.
# In produzione un "pvesh set .../backup-policy --keep 8" (senza --enabled)
# riscriveva enabled=false e DISATTIVAVA i backup automatici, perche' la
# validazione ripartiva da zero invece di fondersi con la policy corrente.
{
    my $cur = { frequency => 'daily', mode => 'full', keep => 7,
                enabled => JSON::PP::true };

    # keep soltanto: enabled e gli altri campi devono restare invariati.
    my $r = PVE::RedisManager::Backup::validate_policy({ keep => 8 }, $cur);
    is($r->{keep}, 8, 'merge: keep aggiornato');
    ok($r->{enabled}, 'merge: enabled CONSERVATO (non azzerato)');
    is($r->{frequency}, 'daily', 'merge: frequency conservata');
    is($r->{mode}, 'full', 'merge: mode conservato');

    # enabled soltanto: keep deve sopravvivere.
    $r = PVE::RedisManager::Backup::validate_policy({ enabled => 0 }, $cur);
    ok(!$r->{enabled}, 'merge: enabled disattivato esplicitamente');
    is($r->{keep}, 7, 'merge: keep conservato');

    # frequency soltanto.
    $r = PVE::RedisManager::Backup::validate_policy({ frequency => 'hourly' }, $cur);
    is($r->{frequency}, 'hourly', 'merge: frequency aggiornata');
    ok($r->{enabled}, 'merge: enabled conservato con solo frequency');

    # null esplicito su keep: intenzionalmente torna al globale.
    $r = PVE::RedisManager::Backup::validate_policy({ keep => undef }, $cur);
    is($r->{keep}, undef, 'merge: keep=undef esplicito lo azzera');

    # enabled esplicito true su policy spenta.
    $r = PVE::RedisManager::Backup::validate_policy(
        { enabled => 1 },
        { frequency => 'daily', mode => 'full', enabled => JSON::PP::false });
    ok($r->{enabled}, 'merge: enabled riattivato');

    # spec vuoto su policy esistente = nessuna modifica.
    $r = PVE::RedisManager::Backup::validate_policy({}, $cur);
    is($r->{keep}, 7, 'merge: nessuna modifica con spec vuoto');
    ok($r->{enabled}, 'merge: nessuna modifica a enabled');
}

# ------------------------------------------------------ _valid_calendar_spec
{
    ok(PVE::RedisManager::Backup::_valid_calendar_spec('daily'), '_valid_calendar_spec: daily');
    ok(PVE::RedisManager::Backup::_valid_calendar_spec('12:30'), '_valid_calendar_spec: HH:MM');
    ok(PVE::RedisManager::Backup::_valid_calendar_spec('*-*-* 03:10:00'), '_valid_calendar_spec: calendar');
    ok(!PVE::RedisManager::Backup::_valid_calendar_spec('boh'), '_valid_calendar_spec: parola rifiutata');
    ok(!PVE::RedisManager::Backup::_valid_calendar_spec(''), '_valid_calendar_spec: vuota rifiutata');
    ok(!PVE::RedisManager::Backup::_valid_calendar_spec(undef), '_valid_calendar_spec: undef rifiutato');
    ok(!PVE::RedisManager::Backup::_valid_calendar_spec("x\ny"), '_valid_calendar_spec: newline rifiutata');
    ok(!PVE::RedisManager::Backup::_valid_calendar_spec('a' x 300), '_valid_calendar_spec: troppo lunga');
}

# ------------------------------------------------------- _render_timer_units
{
    local $ENV{PRM_TEST_MODE} = '1';
    my ($timer, $service) =
        PVE::RedisManager::Backup::_render_timer_units('inst1', { frequency => 'daily', mode => 'full' },
            '/opt/prm');

    like($timer, qr/OnCalendar=\*-\*-\* 03:10:00/, 'timer: calendar daily');
    like($timer, qr/Persistent=true/, 'timer: Persistent');
    like($timer, qr/WantedBy=timers\.target/, 'timer: WantedBy');
    like($timer, qr/istanza inst1/, 'timer: nome istanza');

    like($service, qr/Type=oneshot/, 'service: oneshot');
    like($service, qr/Environment=PRM_HOME=\/opt\/prm/, 'service: PRM_HOME');
    like($service, qr/Environment=PRM_TEST_MODE=1/, 'service: eredita PRM_*');
    like($service, qr{ExecStart=/opt/prm/bin/prm backup run inst1 --mode full},
        'service: ExecStart');

    # frequency custom usata come OnCalendar
    my ($t2) = PVE::RedisManager::Backup::_render_timer_units('i2', { frequency => '*-*-* *:0/15',
        mode => 'rdb' }, '/x');
    like($t2, qr/OnCalendar=\*-\*-\* \*:0\/15/, 'timer: OnCalendar custom');
}

# ------------------------------------------------------------ _trim_backups
{
    my $root = PVE::RedisManager::Paths::backup_dir();
    my $base = "$root/trim";
    remove_tree($base, { error => \my $e }) if -d $base;
    make_path($base);
    for my $i (1 .. 5) {
        make_path("$base/b$i");
        # mtime crescente: b5 il piu' recente
        utime(time() - (10 - $i) * 100, time() - (10 - $i) * 100, "$base/b$i");
    }

    my $st = bless {
        data => { instances => { trim => {} }, settings => {} }
    }, 'FakeStore';
    no warnings 'redefine';
    local *FakeStore::data      = sub { $_[0]->{data} };
    local *FakeStore::save      = sub { 1 };
    local *FakeStore::log_event = sub { };

    PVE::RedisManager::Backup::_trim_backups($st, 'trim');
    my @left = sort grep { -d "$base/$_" } map { $_ =~ s{.*/}{}r }
        glob("$base/*");
    # default keep=7 -> nessuna rimozione con 5 backup
    is(scalar @left, 5, '_trim_backups: keep=7, 5 backup -> nessuno rimosso');

    $st->{data}{instances}{trim}{backup_policy} = { keep => 2 };
    PVE::RedisManager::Backup::_trim_backups($st, 'trim');
    my @left2 = sort grep { -d "$base/$_" } map { $_ =~ s{.*/}{}r }
        glob("$base/*");
    is(scalar @left2, 2, '_trim_backups: keep=2 -> restano 2');
    ok(-d "$base/b5" && -d "$base/b4", '_trim_backups: conserva i piu\' recenti');

    # backup_keep globale
    $st->{data}{instances}{trim}{backup_policy} = {};
    $st->{data}{settings}{backup_keep} = 1;
    PVE::RedisManager::Backup::_trim_backups($st, 'trim');
    my @left3 = grep { -d "$base/$_" } map { $_ =~ s{.*/}{}r } glob("$base/*");
    is(scalar @left3, 1, '_trim_backups: backup_keep globale rispettato');
    ok(-d "$base/b5", '_trim_backups: resta il piu\' recente');
}

# ----------------------------------------------------- versioni e _copy_files
{
    is_deeply([ PVE::RedisManager::Backup::_version_parts('8.0.2') ], [ '8', '0' ],
        '_version_parts: prime due componenti');
    is_deeply([ PVE::RedisManager::Backup::_version_parts('7') ], ['7'], '_version_parts: una componente');
    is_deeply([ PVE::RedisManager::Backup::_version_parts(undef) ], [], '_version_parts: undef -> vuoto');

    is(PVE::RedisManager::Backup::_cmp_version_parts([ '8', '0' ], [ '7', '2' ]), 1,
        '_cmp_version_parts: 8.0 > 7.2');
    is(PVE::RedisManager::Backup::_cmp_version_parts([ '7', '0' ], [ '8', '0' ]), -1,
        '_cmp_version_parts: 7.0 < 8.0');
    is(PVE::RedisManager::Backup::_cmp_version_parts([ '8', '0' ], [ '8', '0' ]), 0,
        '_cmp_version_parts: uguali -> 0');

    # _copy_files
    my $bd = "$tmp/cp";
    make_path("$bd/appendonlydir/nested");
    wf("$bd/dump.rdb", 'rdb');
    wf("$bd/appendonlydir/a.aof", 'aof');
    wf("$bd/appendonlydir/nested/b.aof", 'nested');
    my $dd = "$tmp/dd";
    make_path($dd);
    PVE::RedisManager::Backup::_copy_files($bd, $dd, [ 'dump.rdb', 'appendonlydir', 'inesistente' ]);
    is(rf("$dd/dump.rdb"), 'rdb', '_copy_files: file copiato');
    is(rf("$dd/appendonlydir/a.aof"), 'aof', '_copy_files: albero copiato');
    is(rf("$dd/appendonlydir/nested/b.aof"), 'nested', '_copy_files: annidato copiato');
    ok(!-e "$dd/inesistente", '_copy_files: sorgente assente ignorata');
}

# --------------------------------------------------------- preview_restore
{
    clean_backups();
    my $root = PVE::RedisManager::Paths::backup_dir();
    my $st_cls = 'PVE::RedisManager::Store';

    # meta con file dati e versione 8.0.2.
    # NOTA: il file si chiama 'dump.rdb' per soddisfare data_files/, ma il
    # contenuto non e' un RDB valido: verify_backup chiamerebbe
    # redis-check-rdb e lo segnalerebbe. Per isolare la logica di preview
    # usiamo un nome dati generico dentro appendonlydir/.
    make_path("$root/pi/p1/appendonlydir");
    wf("$root/pi/p1/appendonlydir/app.aof", 'x');
    my $sha = PVE::RedisManager::Backup::_sha256(
        "$root/pi/p1/appendonlydir/app.aof");
    wf("$root/pi/p1/meta.json", JSON::PP->new->canonical->encode({
        created => '2026-01-01T00:00:00', mode => 'full',
        redis_version => '8.0.2',
        files => { 'appendonlydir/app.aof' => { sha256 => $sha, size => 1 } },
    }));

    my $fake = bless {
        data => { instances => {
            pi      => { name => 'pi', version => '8.0.2' },
            vecchia => { name => 'vecchia', version => '6.2.0' },
            nuova   => { name => 'nuova', version => '9.0.0' },
        } },
    }, 'PStore';
    no warnings 'redefine';
    local *PStore::data = sub { $_[0]->{data} };
    local *PVE::RedisManager::Store::get_store = sub { $fake };

    my $pv = PVE::RedisManager::Backup::preview_restore('pi', 'p1');
    ok($pv->{integrity}{ok} ? 1 : 0, 'preview: integrita\' ok');
    is_deeply($pv->{data_files}, ['appendonlydir/app.aof'], 'preview: data_files');
    ok(!exists $pv->{compatibility}{error}, 'preview: stessa versione -> nessun errore');

    # backup piu' recente dell'istanza -> errore
    $fake->{data}{instances}{pi}{version} = '6.2.0';
    my $pv2 = PVE::RedisManager::Backup::preview_restore('pi', 'p1');
    like($pv2->{compatibility}{error} // '', qr/piu' recente dell'istanza/,
        'preview: backup piu\' recente -> errore');

    # backup piu' vecchio -> warning
    $fake->{data}{instances}{pi}{version} = '9.0.0';
    my $pv3 = PVE::RedisManager::Backup::preview_restore('pi', 'p1');
    like($pv3->{compatibility}{warning} // '', qr/aggiornamento implicito/,
        'preview: backup piu\' vecchio -> warning');

    # target esistente -> errore
    my $pv4 = PVE::RedisManager::Backup::preview_restore('pi', 'p1', 'nuova');
    like($pv4->{compatibility}{error} // '', qr/target gia' esistente/,
        'preview: target esistente -> errore');
    ok(!$pv4->{compatibility}{new_instance}, 'preview: new_instance false');

    # target nuovo -> new_instance true, nessun errore
    my $pv5 = PVE::RedisManager::Backup::preview_restore('pi', 'p1', 'creata-dopo');
    ok($pv5->{compatibility}{new_instance}, 'preview: target nuovo -> new_instance');
    ok(!exists $pv5->{compatibility}{error}, 'preview: target nuovo -> nessun errore');
    like($pv5->{compatibility}{note} // '', qr/NUOVA istanza dedicata/,
        'preview: nota nuova istanza');

    # F-005b: backup senza file dati
    make_path("$root/pi/p2");
    wf("$root/pi/p2/redis.conf", 'port 6379');
    my $sha2 = PVE::RedisManager::Backup::_sha256("$root/pi/p2/redis.conf");
    wf("$root/pi/p2/meta.json", JSON::PP->new->canonical->encode({
        files => { 'redis.conf' => { sha256 => $sha2, size => 10 } },
    }));
    my $pv6 = PVE::RedisManager::Backup::preview_restore('pi', 'p2');
    is_deeply($pv6->{data_files}, [], 'preview: nessun file dati');
    like($pv6->{compatibility}{warning} // '', qr/NON contiene file dati/,
        'preview: F-005b warning');
}

# ------------------------------------------------------- guard sulle mutation
{
    # restore_backup richiede conferma esplicita
    my $ok = eval { PVE::RedisManager::Backup::restore_backup('pi', 'p1'); 1 };
    ok(!$ok, 'restore_backup: senza confirm -> errore');
    like($@, qr/conferma esplicita richiesta/,
        'restore_backup: messaggio come Python');

    $ok = eval { PVE::RedisManager::Backup::repair_backup('pi', 'p1'); 1 };
    ok(!$ok, 'repair_backup: senza confirm -> errore');
    like($@, qr/conferma esplicita richiesta/,
        'repair_backup: messaggio come Python');

    # create_backup con modo non valido
    $ok = eval { PVE::RedisManager::Backup::create_backup('pi', 'boh'); 1 };
    ok(!$ok, 'create_backup: modo non valido -> errore');
    like($@, qr/modalita' 'boh' non valida/,
        'create_backup: messaggio come Python');
}

done_testing();
