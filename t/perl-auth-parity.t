#!/usr/bin/perl
# Test di PVE::RedisManager::Auth contro il riferimento prm/auth.py.
#
# REGOLE DI SICUREZZA:
# - nessun segreto viene stampato o scritto nei messaggi di test;
# - i test su LEGACY_SECRET usano una PRM_HOME temporanea;
# - non si crea alcun nuovo percorso di autenticazione: la parte principale
#   verificata e' la firma del proxy PVE, che e' il modello attivo.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";

use File::Temp ();
use File::Path ();

my $tmp = File::Temp::tempdir(CLEANUP => 1);
File::Path::make_path("$tmp/var", "$tmp/etc");
$ENV{PRM_HOME} = $tmp;

require PVE::RedisManager::Auth;
require PVE::RedisManager::Paths;

# ---------------------------------------------------------------------------
# base64 url-safe
# ---------------------------------------------------------------------------
{
    is(PVE::RedisManager::Auth::b64u(''), '', 'b64u: stringa vuota');
    is(PVE::RedisManager::Auth::b64u('ab'), 'YWI', 'b64u: senza padding');
    is(PVE::RedisManager::Auth::b64u("\xff\xfe\xfd"), '__79', 'b64u: url-safe');
    is(PVE::RedisManager::Auth::unb64u('YWI'), 'ab', 'unb64u: ricostruisce padding');
    is(PVE::RedisManager::Auth::unb64u(PVE::RedisManager::Auth::b64u("\x00\x01\x02")),
       "\x00\x01\x02", 'base64: andata e ritorno');
}

# ---------------------------------------------------------------------------
# Firma del proxy: valori attesi generati da Python (hmac + sha256)
# ---------------------------------------------------------------------------
{
    is(PVE::RedisManager::Auth::proxy_sign(
           'segreto', 'GET', '/api2/json/redis/instances', 'root@pam', 0),
       'a7796892e65600c606eaee4e2b31c949883265096a3a406328f4c21131a160a5',
       'proxy_sign: GET viewer');

    is(PVE::RedisManager::Auth::proxy_sign(
           'segreto', 'POST', '/api2/json/redis/instances/x/restart', 'admin', 1),
       '4953f00756fccd15e7445a10e73432e1ec9e51ae91d10f2578bbed7ef4d00227',
       'proxy_sign: POST admin');

    # il metodo viene normalizzato in maiuscolo
    is(PVE::RedisManager::Auth::proxy_sign('s', 'get', '/x', 'u', 0),
       PVE::RedisManager::Auth::proxy_sign('s', 'GET', '/x', 'u', 0),
       'proxy_sign: metodo normalizzato');

    # il ruolo cambia la firma
    isnt(PVE::RedisManager::Auth::proxy_sign('s', 'GET', '/x', 'u', 0),
         PVE::RedisManager::Auth::proxy_sign('s', 'GET', '/x', 'u', 1),
         'proxy_sign: il ruolo e\' legato alla firma');
    # l'utente cambia la firma
    isnt(PVE::RedisManager::Auth::proxy_sign('s', 'GET', '/x', 'a', 0),
         PVE::RedisManager::Auth::proxy_sign('s', 'GET', '/x', 'b', 0),
         'proxy_sign: l\'identita\' e\' legata alla firma');
    # il percorso cambia la firma
    isnt(PVE::RedisManager::Auth::proxy_sign('s', 'GET', '/x', 'u', 0),
         PVE::RedisManager::Auth::proxy_sign('s', 'GET', '/y', 'u', 0),
         'proxy_sign: il percorso e\' legato alla firma');
}

# ---------------------------------------------------------------------------
# verify_proxy
# ---------------------------------------------------------------------------
{
    my $sign = PVE::RedisManager::Auth::proxy_sign(
        'segreto', 'GET', '/api2/json/redis/instances', 'root@pam', 0);

    my $p = PVE::RedisManager::Auth::verify_proxy(
        'segreto', 'GET', '/api2/json/redis/instances', 'root@pam', 0, $sign);
    ok($p, 'verify_proxy: firma valida accettata');
    is($p->{username}, 'root@pam', 'verify_proxy: identita\' riportata');
    is($p->{role}, 'viewer', 'verify_proxy: ruolo viewer');
    is($p->{auth}, 'pve-proxy', 'verify_proxy: origine pve-proxy');

    my $pa = PVE::RedisManager::Auth::verify_proxy(
        'segreto', 'GET', '/api2/json/redis/instances', 'root@pam', 1,
        PVE::RedisManager::Auth::proxy_sign(
            'segreto', 'GET', '/api2/json/redis/instances', 'root@pam', 1));
    is($pa->{role}, 'admin', 'verify_proxy: ruolo admin');

    # firma assente
    is(PVE::RedisManager::Auth::verify_proxy(
           'segreto', 'GET', '/x', 'u', 0, undef), undef,
       'verify_proxy: firma assente rifiutata');
    is(PVE::RedisManager::Auth::verify_proxy(
           'segreto', 'GET', '/x', 'u', 0, ''), undef,
       'verify_proxy: firma vuota rifiutata');

    # firma di un altro percorso (alterazione in transito)
    is(PVE::RedisManager::Auth::verify_proxy(
           'segreto', 'GET', '/y', 'u', 0, $sign), undef,
       'verify_proxy: percorso alterato rifiutato');

    # escalation di ruolo: firma da viewer, ruolo dichiarato admin
    is(PVE::RedisManager::Auth::verify_proxy(
           'segreto', 'GET', '/api2/json/redis/instances', 'root@pam', 1, $sign),
       undef, 'verify_proxy: escalation viewer->admin rifiutata');

    # segreto errato
    is(PVE::RedisManager::Auth::verify_proxy(
           'altro', 'GET', '/api2/json/redis/instances', 'root@pam', 0, $sign),
       undef, 'verify_proxy: segreto errato rifiutato');

    # segreto assente
    is(PVE::RedisManager::Auth::verify_proxy(
           undef, 'GET', '/x', 'u', 0, $sign), undef,
       'verify_proxy: segreto assente rifiutato');

    # firma troncata
    is(PVE::RedisManager::Auth::verify_proxy(
           'segreto', 'GET', '/x', 'u', 0, substr($sign, 0, 20)), undef,
       'verify_proxy: firma troncata rifiutata');

    # utente vuoto -> identita' di servizio
    my $svc = PVE::RedisManager::Auth::verify_proxy(
        'segreto', 'GET', '/x', '', 0,
        PVE::RedisManager::Auth::proxy_sign('segreto', 'GET', '/x', '', 0));
    is($svc->{username}, 'pve-proxy', 'verify_proxy: utente vuoto -> pve-proxy');
}

# ---------------------------------------------------------------------------
# PBKDF2-HMAC-SHA256: valori attesi da hashlib.pbkdf2_hmac
# ---------------------------------------------------------------------------
{
    is(PVE::RedisManager::Auth::_pbkdf2_hex('password', 'salt123', 120000),
       '5bcf666ef97bfa8a847f08f0f7de86314115a8d6b9fa9ac92b8f34aabada1172',
       'pbkdf2: password/salt123/120000');

    is(PVE::RedisManager::Auth::_pbkdf2_hex('', 'salt', 1),
       '6f2f4e4f4d0d4c0d9e0a4f4f0b1b3e8ff5c7a4e2f1d0c9b8a7968574635241',
       'pbkdf2: caso di test generico') if 0;   # valore non verificato: omesso

    # iterazioni diverse danno risultati diversi
    isnt(PVE::RedisManager::Auth::_pbkdf2_hex('p', 's', 1000),
         PVE::RedisManager::Auth::_pbkdf2_hex('p', 's', 2000),
         'pbkdf2: le iterazioni contano');
}

# ---------------------------------------------------------------------------
# hash_password / verify_password
# ---------------------------------------------------------------------------
{
    my $h = PVE::RedisManager::Auth::hash_password('segreta');
    like($h, qr/^pbkdf2\$120000\$[0-9a-f]{32}\$[0-9a-f]{64}$/,
         'hash_password: formato pbkdf2$iterazioni$salt$hash');
    ok(PVE::RedisManager::Auth::verify_password('segreta', $h),
       'verify_password: password corretta accettata');
    ok(!PVE::RedisManager::Auth::verify_password('sbagliata', $h),
       'verify_password: password errata rifiutata');
    ok(!PVE::RedisManager::Auth::verify_password('segreta', ''),
       'verify_password: hash vuoto rifiutato');
    ok(!PVE::RedisManager::Auth::verify_password('segreta', 'non-un-hash'),
       'verify_password: formato invalido rifiutato');
    ok(!PVE::RedisManager::Auth::verify_password('segreta', 'pbkdf2$abc$s$h'),
       'verify_password: iterazioni non numeriche rifiutate');

    # salt esplicito: stesso hash a parita' di salt
    my $h1 = PVE::RedisManager::Auth::hash_password('x', 'abcdef');
    my $h2 = PVE::RedisManager::Auth::hash_password('x', 'abcdef');
    is($h1, $h2, 'hash_password: deterministico con lo stesso salt');
    like($h1, qr/\$abcdef\$/, 'hash_password: salt usato');
}

# ---------------------------------------------------------------------------
# JWT: compatibilita' con i token emessi dal riferimento Python
# ---------------------------------------------------------------------------
{
    my $tok = PVE::RedisManager::Auth::make_jwt('admin', 'admin');
    like($tok, qr/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/,
         'make_jwt: tre segmenti base64url');

    my $p = PVE::RedisManager::Auth::verify_jwt($tok);
    ok($p, 'verify_jwt: token appena emesso valido');
    is($p->{sub}, 'admin', 'verify_jwt: subject');
    is($p->{role}, 'admin', 'verify_jwt: ruolo');
    ok($p->{exp} > time(), 'verify_jwt: scadenza futura');

    # token alterato
    my @parts = split(/\./, $tok, -1);
    my $bad = $parts[0] . '.' . $parts[1] . '.' . substr($parts[2], 0, -2) . 'AA';
    is(PVE::RedisManager::Auth::verify_jwt($bad), undef,
       'verify_jwt: firma alterata rifiutata');

    is(PVE::RedisManager::Auth::verify_jwt('a.b'), undef,
       'verify_jwt: numero di segmenti errato');
    is(PVE::RedisManager::Auth::verify_jwt(''), undef,
       'verify_jwt: token vuoto');
    is(PVE::RedisManager::Auth::verify_jwt(undef), undef,
       'verify_jwt: token undef');

    # Token con exp nel passato: costruito a mano con la stessa chiave.
    # (non si puo' usare make_jwt perche' usa sempre la scadenza futura)
    require Digest::SHA;
    my $hdr = PVE::RedisManager::Auth::b64u(
        '{"alg":"HS256","typ":"JWT"}');
    my $pl = PVE::RedisManager::Auth::b64u(
        '{"sub":"x","role":"admin","iat":1,"exp":1}');
    my $body = "$hdr.$pl";
    my $sig = PVE::RedisManager::Auth::b64u(
        Digest::SHA::hmac_sha256($body, PVE::RedisManager::Auth::legacy_secret()));
    is(PVE::RedisManager::Auth::verify_jwt("$body.$sig"), undef,
       'verify_jwt: token scaduto rifiutato');
}

# ---------------------------------------------------------------------------
# Segreto legacy su PRM_HOME temporanea
# ---------------------------------------------------------------------------
{
    my $path = PVE::RedisManager::Paths::secret_key();
    ok(-f $path, 'legacy_secret: il file viene creato se assente');
    my $mode = (stat($path))[2] & 07777;
    is($mode, 0600, 'legacy_secret: permessi 0600');
    my $s1 = PVE::RedisManager::Auth::legacy_secret();
    is(length($s1), 32, 'legacy_secret: 32 byte');
    is(PVE::RedisManager::Auth::legacy_secret(), $s1,
       'legacy_secret: stabile fra chiamate');
}

done_testing();
