#!/usr/bin/perl
# PVE::RedisManager::Auth — DECISIONE A
#
# Verifica che l'autenticazione sia SOLO quella PVE:
#   - firma/verifica del proxy interno (HMAC-SHA256);
#   - confronto a tempo costante;
#   - assenza TOTALE del sistema locale (PBKDF2, JWT, login, utenti);
#   - nessun segreto nei log.
#
# I test non creano alcun percorso di autenticazione alternativo: la parte
# legacy e' stata rimossa e viene qui verificata come ASSENTE.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);

use lib 'src';

my $tmp = tempdir(CLEANUP => 1);
$ENV{PRM_HOME} = $tmp;

require PVE::RedisManager::Paths;
PVE::RedisManager::Paths::ensure_dirs();
require PVE::RedisManager::Auth;

my $A = 'PVE::RedisManager::Auth';

# ---------------------------------------------------------------- superficie
{
    # Il modulo deve esporre solo le funzioni del proxy PVE.
    for my $sub (qw(proxy_secret proxy_sign verify_proxy redact_token)) {
        ok("PVE::RedisManager::Auth"->can($sub), "esposta: $sub()");
    }

    # Il sistema locale NON deve esistere piu' (Decisione A).
    for my $gone (qw(hash_password verify_password make_jwt verify_jwt
                     legacy_secret jwt_ttl _pbkdf2_hex b64u unb64u)) {
        ok(!"PVE::RedisManager::Auth"->can($gone), "rimossa: $gone()");
    }
}

# ------------------------------------------------------------------ firma HMAC
{
    my $secret = 'segreto-di-prova-0123456789abcdef';
    my $sig = PVE::RedisManager::Auth::proxy_sign($secret, 'GET', '/api/v1/instances', 'root@pam', 1);
    like($sig, qr/^[0-9a-f]{64}$/, 'proxy_sign: HMAC-SHA256 esadecimale');

    # deterministica
    is(PVE::RedisManager::Auth::proxy_sign($secret, 'GET', '/api/v1/instances', 'root@pam', 1),
        $sig, 'proxy_sign: deterministica');

    # il metodo e' normalizzato in maiuscolo
    is(PVE::RedisManager::Auth::proxy_sign($secret, 'get', '/api/v1/instances', 'root@pam', 1),
        $sig, 'proxy_sign: metodo normalizzato in maiuscolo');

    # ogni componente del messaggio cambia la firma
    isnt(PVE::RedisManager::Auth::proxy_sign($secret, 'POST', '/api/v1/instances', 'root@pam', 1),
        $sig, 'proxy_sign: metodo diverso -> firma diversa');
    isnt(PVE::RedisManager::Auth::proxy_sign($secret, 'GET', '/api/v1/altro', 'root@pam', 1),
        $sig, 'proxy_sign: percorso diverso -> firma diversa');
    isnt(PVE::RedisManager::Auth::proxy_sign($secret, 'GET', '/api/v1/instances', 'altro@pve', 1),
        $sig, 'proxy_sign: utente diverso -> firma diversa');
    isnt(PVE::RedisManager::Auth::proxy_sign($secret, 'GET', '/api/v1/instances', 'root@pam', 0),
        $sig, 'proxy_sign: ruolo diverso -> firma diversa');
    isnt(PVE::RedisManager::Auth::proxy_sign('altro-segreto', 'GET', '/api/v1/instances', 'root@pam', 1),
        $sig, 'proxy_sign: segreto diverso -> firma diversa');

    # compatibilita' con il formato documentato
    require Digest::SHA;
    my $expect = Digest::SHA::hmac_sha256_hex(
        'GET|/api/v1/instances|root@pam|1', $secret);
    is($sig, $expect, 'proxy_sign: formato <METODO>|<path>|<user>|<0|1>');
}

# ------------------------------------------------------------ verify_proxy
{
    my $secret = 'segreto-di-prova-0123456789abcdef';
    my $sig = PVE::RedisManager::Auth::proxy_sign($secret, 'GET', '/api/v1/instances', 'root@pam', 1);

    my $p = PVE::RedisManager::Auth::verify_proxy($secret, 'GET', '/api/v1/instances', 'root@pam', 1, $sig);
    ok($p, 'verify_proxy: firma valida -> principal');
    is($p->{username}, 'root@pam', 'verify_proxy: username da PVE');
    is($p->{role}, 'admin', 'verify_proxy: Sys.Modify -> admin');
    is($p->{auth}, 'pve-proxy', 'verify_proxy: modo pve-proxy');
    is($p->{token}, '', 'verify_proxy: nessun token locale');

    # viewer
    my $vsig = PVE::RedisManager::Auth::proxy_sign($secret, 'GET', '/api/v1/instances', 'viewer@pve', 0);
    my $vp = PVE::RedisManager::Auth::verify_proxy($secret, 'GET', '/api/v1/instances', 'viewer@pve', 0, $vsig);
    ok($vp, 'verify_proxy: viewer con firma valida');
    is($vp->{role}, 'viewer', 'verify_proxy: senza Sys.Modify -> viewer');

    # firma assente o vuota
    is(PVE::RedisManager::Auth::verify_proxy($secret, 'GET', '/api/v1/instances', 'root@pam', 1, undef),
        undef, 'verify_proxy: firma assente -> undef');
    is(PVE::RedisManager::Auth::verify_proxy($secret, 'GET', '/api/v1/instances', 'root@pam', 1, ''),
        undef, 'verify_proxy: firma vuota -> undef');

    # segreto assente
    is(PVE::RedisManager::Auth::verify_proxy(undef, 'GET', '/api/v1/instances', 'root@pam', 1, $sig),
        undef, 'verify_proxy: segreto assente -> undef');
    is(PVE::RedisManager::Auth::verify_proxy('', 'GET', '/api/v1/instances', 'root@pam', 1, $sig),
        undef, 'verify_proxy: segreto vuoto -> undef');

    # firma manomessa
    my $bad = $sig;
    substr($bad, 0, 1) = (substr($bad, 0, 1) eq 'a' ? 'b' : 'a');
    is(PVE::RedisManager::Auth::verify_proxy($secret, 'GET', '/api/v1/instances', 'root@pam', 1, $bad),
        undef, 'verify_proxy: firma manomessa -> undef');

    # escalation di ruolo: firma da viewer presentata come admin
    is(PVE::RedisManager::Auth::verify_proxy($secret, 'GET', '/api/v1/instances', 'viewer@pve', 1, $vsig),
        undef, 'verify_proxy: escalation viewer->admin rifiutata');

    # metodo diverso: firma non riutilizzabile
    is(PVE::RedisManager::Auth::verify_proxy($secret, 'DELETE', '/api/v1/instances', 'root@pam', 1, $sig),
        undef, 'verify_proxy: firma non riutilizzabile su altro metodo');

    # percorso diverso
    is(PVE::RedisManager::Auth::verify_proxy($secret, 'GET', '/api/v1/altro', 'root@pam', 1, $sig),
        undef, 'verify_proxy: firma non riutilizzabile su altro percorso');

    # utente anonimo: identita' segnaposto ma firma comunque obbligatoria
    my $asig = PVE::RedisManager::Auth::proxy_sign($secret, 'GET', '/api/v1/instances', '', 0);
    my $ap = PVE::RedisManager::Auth::verify_proxy($secret, 'GET', '/api/v1/instances', '', 0, $asig);
    ok($ap, 'verify_proxy: utente vuoto con firma valida');
    is($ap->{username}, 'pve-proxy', 'verify_proxy: username segnaposto');
}

# --------------------------------------------------------------- redact_token
{
    my $secret = 'segreto-molto-segreto';
    is(PVE::RedisManager::Auth::redact_token("header X-PRM-Token: $secret fine", $secret),
        'header X-PRM-Token: *** fine', 'redact_token: segreto oscurato');
    is(PVE::RedisManager::Auth::redact_token('nessun segreto qui', $secret),
        'nessun segreto qui', 'redact_token: testo senza segreto invariato');
    is(PVE::RedisManager::Auth::redact_token(undef, $secret), undef, 'redact_token: undef');
    is(PVE::RedisManager::Auth::redact_token('testo', undef), 'testo', 'redact_token: segreto undef');
    is(PVE::RedisManager::Auth::redact_token('testo', ''), 'testo', 'redact_token: segreto vuoto');
}

done_testing();
