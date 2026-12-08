package PVE::RedisManager::Auth;

# Autenticazione e autorizzazione del Redis Manager - DECISIONE A.
#
# Unico provider di identita': Proxmox VE.
#
# Modello:
#   - il frontend parla con pveproxy su /api2/json/redis;
#   - PVE verifica il ticket e applica i permessi ACL nativi
#     (Sys.Audit per le letture, Sys.Modify per le mutazioni);
#   - PVE::API2::Redis inoltra la richiesta al backend firmandola con un
#     segreto condiviso (HMAC-SHA256) che lega metodo, percorso, utente e
#     ruolo;
#   - il backend NON decide chi e' l'utente: riceve identita' e ruolo gia'
#     verificati da PVE e ne controlla solo la firma.
#
# VIETATI e rimossi da questo modulo:
#   - login locale con password PBKDF2;
#   - emissione di JWT locali (HS256);
#   - gestione parallela di utenti/password locali;
#   - qualunque percorso di autenticazione alternativo a PVE.
#
# Il modulo espone quindi SOLO:
#   proxy_secret()  - segreto condiviso con PVE::API2::Redis
#   proxy_sign()    - calcolo della firma HMAC
#   verify_proxy()  - verifica a tempo costante della firma
#   redact_token()  - ausilio per non stampare segreti nei log

use strict;
use warnings;

# Segreto del proxy PVE. La generazione e i permessi sono responsabilita'
# di Paths::proxy_secret (file 0600 in /etc/pve-redis, mai versionato).
sub proxy_secret { return PVE::RedisManager::Paths::proxy_secret() }

# ---------------------------------------------------------------------------
# Firma del proxy interno
# ---------------------------------------------------------------------------

# Firma HMAC-SHA256 del proxy interno.
# Il messaggio firmato lega metodo, percorso, identita' e ruolo: nessuno di
# questi puo' essere alterato in transito senza invalidare la firma.
# Formato: HMAC(secret, '<METODO>|<path>|<user>|<1|0>').
sub proxy_sign {
    my ($secret, $method, $path, $user, $is_admin) = @_;
    $secret = '' if !defined $secret;
    $method = uc($method // 'GET');
    $path   = '' if !defined $path;
    $user   = '' if !defined $user;
    my $msg = "$method|$path|$user|" . ($is_admin ? '1' : '0');
    require Digest::SHA;
    return Digest::SHA::hmac_sha256_hex($msg, $secret);
}

# Confronto a tempo costante: non esce al primo byte diverso.
sub _const_eq {
    my ($a, $b) = @_;
    return 0 if !defined $a || !defined $b;
    return 0 if length($a) != length($b);
    my $diff = 0;
    for my $i (0 .. length($a) - 1) {
        $diff |= ord(substr($a, $i, 1)) ^ ord(substr($b, $i, 1));
    }
    return $diff == 0 ? 1 : 0;
}

# Verifica la firma del proxy.
# Restituisce il principal (identita' + ruolo gia' decisi da PVE) oppure
# undef se la firma manca, e' malformata o non corrisponde.
sub verify_proxy {
    my ($secret, $method, $path, $user, $is_admin, $sign) = @_;
    return undef if !defined $secret || $secret eq '';
    return undef if !defined $sign   || $sign   eq '';
    my $expect = proxy_sign($secret, $method, $path, $user, $is_admin);
    return undef if !_const_eq($sign, $expect);
    return {
        token    => '',
        username => (defined $user && $user ne '' ? $user : 'pve-proxy'),
        role     => $is_admin ? 'admin' : 'viewer',
        auth     => 'pve-proxy',
    };
}

# ---------------------------------------------------------------------------
# Ausilio: mai segreti nei log
# ---------------------------------------------------------------------------

# Sostituisce ogni occorrenza del segreto con un segnaposto, per rendere
# innocuo il logging accidentale di header o URL firmati.
sub redact_token {
    my ($text, $secret) = @_;
    return $text if !defined $text;
    return $text if !defined $secret || $secret eq '';
    $text =~ s/\Q$secret\E/***/g;
    return $text;
}

1;
