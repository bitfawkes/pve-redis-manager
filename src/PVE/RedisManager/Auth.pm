package PVE::RedisManager::Auth;
# Autenticazione del Redis Manager.
#
# MODELLO ATTUALE (nativo PVE):
# il frontend parla con pveproxy su /api2/json/redis; PVE::API2::Redis
# applica i permessi (/  Sys.Audit per le letture, Sys.Modify per le
# mutazioni) e inoltra la richiesta al backend firmandola con un segreto
# condiviso. Il backend NON decide chi e' l'utente: riceve identita' e ruolo
# gia' verificati da PVE e ne controlla solo la firma.
#
# Le funzioni di questo modulo coprono quindi:
# - firma/verifica del proxy interno (HMAC-SHA256, formato identico al proxy
#   Perl: HMAC(secret, '<METODO>|<path>|<user>|<1|0>'));
# - helper crittografici usati dai token legacy.
#
# SISTEMA LEGACY (deprecato):
# prm/auth.py conteneva anche utenti locali con password PBKDF2 e JWT
# HS256. E' un secondo sistema di autenticazione parallelo a PVE: il vincolo
# di progetto lo vieta come percorso primario. Qui resta SOLO come
# compatibilita' per i token gia' emessi (verify_jwt) e per la gestione
# degli utenti esistenti, senza mai creare nuovi percorsi di accesso.

use strict;
use warnings;
use Time::HiRes ();
use MIME::Base64 ();

# Durata dei token legacy (12 ore), invariata rispetto al riferimento.
sub jwt_ttl { return 12 * 3600 }

# ---------------------------------------------------------------------------
# Base64 URL-safe senza padding
# ---------------------------------------------------------------------------

sub b64u {
    my ($data) = @_;
    $data = '' if !defined $data;
    my $e = MIME::Base64::encode_base64($data, '');
    $e =~ tr{+/}{-_};
    $e =~ s/=+$//;
    return $e;
}

sub unb64u {
    my ($s) = @_;
    $s //= '';
    my $d = $s;
    $d =~ tr{-_}{+/};
    # ripristina il padding
    my $pad = length($d) % 4;
    $d .= '=' x (4 - $pad) if $pad;
    my $raw = MIME::Base64::decode_base64($d);
    return defined $raw ? $raw : '';
}

# ---------------------------------------------------------------------------
# Segreto condiviso
# ---------------------------------------------------------------------------

# Segreto del proxy PVE (file gia' gestito da Paths).
sub proxy_secret { return PVE::RedisManager::Paths::proxy_secret() }

# Segreto dei token legacy. Il file viene creato se assente, con permessi 0600.
sub legacy_secret {
    require PVE::RedisManager::Paths;
    my $path = PVE::RedisManager::Paths::secret_key();
    PVE::RedisManager::Paths::ensure_dirs();

    if (!-f $path) {
        my $buf = '';
        if (open(my $rnd, '<:raw', '/dev/urandom')) {
            my $got = read($rnd, $buf, 32);
            close($rnd);
            $buf = '' if !defined $got;
        }
        if (length($buf) != 32) {
            # senza /dev/urandom non si inventano chiavi prevedibili
            die "impossibile generare il segreto: /dev/urandom non leggibile\n";
        }
        if (open(my $fh, '>:raw', $path)) {
            print $fh $buf;
            close($fh);
            chmod(0600, $path);
        } else {
            die "impossibile scrivere $path: $!\n";
        }
        return $buf;
    }

    open(my $fh, '<:raw', $path) or die "impossibile leggere $path: $!\n";
    local $/ = undef;
    my $s = <$fh>;
    close($fh);
    return defined $s ? $s : '';
}

# ---------------------------------------------------------------------------
# Firma del proxy interno (percorso attivo)
# ---------------------------------------------------------------------------

# Firma HMAC-SHA256 del proxy interno.
# Formato IDENTICO al proxy Perl: lega metodo, percorso, identita' e ruolo,
# cosi' nessuno di questi puo' essere alterato in transito.
sub proxy_sign {
    my ($secret, $method, $path, $user, $is_admin) = @_;
    $secret = '' if !defined $secret;
    $method = uc($method // 'GET');
    $path //= '';
    $user //= '';
    my $msg = "$method|$path|$user|" . ($is_admin ? '1' : '0');
    require Digest::SHA;
    return Digest::SHA::hmac_sha256_hex($msg, $secret);
}

# Verifica la firma del proxy. Confronto a tempo costante.
sub verify_proxy {
    my ($secret, $method, $path, $user, $is_admin, $sign) = @_;
    return undef if !defined $secret || $secret eq '';
    return undef if !defined $sign || $sign eq '';
    my $expect = proxy_sign($secret, $method, $path, $user, $is_admin);
    return undef if length($sign) != length($expect);
    # confronto a tempo costante: non esce al primo byte diverso
    my $diff = 0;
    for my $i (0 .. length($expect) - 1) {
        $diff |= ord(substr($sign, $i, 1)) ^ ord(substr($expect, $i, 1));
    }
    return undef if $diff != 0;
    return {
        token    => '',
        username => ($user ne '' ? $user : 'pve-proxy'),
        role     => $is_admin ? 'admin' : 'viewer',
        auth     => 'pve-proxy',
    };
}

# ---------------------------------------------------------------------------
# Token legacy (compatibilita', non nuovo percorso di accesso)
# ---------------------------------------------------------------------------

sub _json_canonical {
    my ($v) = @_;
    require JSON::PP;
    return JSON::PP->new->canonical->encode($v);
}

sub make_jwt {
    my ($username, $role) = @_;
    require PVE::RedisManager::Paths;
    my $header = _json_canonical({ alg => 'HS256', typ => 'JWT' });
    my $now = int(Time::HiRes::time());
    my $payload = _json_canonical({
        sub => $username, role => $role, iat => $now, exp => $now + jwt_ttl(),
    });
    my $body = b64u($header) . '.' . b64u($payload);
    require Digest::SHA;
    my $sig = Digest::SHA::hmac_sha256($body, legacy_secret());
    return $body . '.' . b64u($sig);
}

sub verify_jwt {
    my ($token) = @_;
    return undef if !defined $token || $token eq '';
    my @parts = split(/\./, $token, -1);
    return undef if scalar(@parts) != 3;
    my ($head_b64, $payload_b64, $sig_b64) = @parts;

    my $body = "$head_b64.$payload_b64";
    require Digest::SHA;
    my $expect = Digest::SHA::hmac_sha256($body, legacy_secret());
    my $got = unb64u($sig_b64);
    return undef if length($got) != length($expect);

    my $diff = 0;
    for my $i (0 .. length($expect) - 1) {
        $diff |= ord(substr($got, $i, 1)) ^ ord(substr($expect, $i, 1));
    }
    return undef if $diff != 0;

    require JSON::PP;
    my $payload = eval { JSON::PP->new->decode(unb64u($payload_b64)) };
    return undef if !$payload || ref $payload ne 'HASH';
    my $exp = $payload->{exp} // 0;
    return undef if $exp < Time::HiRes::time();
    return $payload;
}

# ---------------------------------------------------------------------------
# Password locali (legacy)
# ---------------------------------------------------------------------------
# Restano perche' gli utenti gia' in store devono poter essere rimossi o
# avere la password ruotata. Non si creano nuovi percorsi: la WebGUI usa il
# ticket PVE.

sub hash_password {
    my ($password, $salt) = @_;
    require PVE::RedisManager::Acl;
    $salt = PVE::RedisManager::Acl::gen_password() if !defined $salt;
    my $dk = _pbkdf2_hex($password // '', $salt, 120_000);
    return "pbkdf2\$120000\$$salt\$$dk";
}

sub verify_password {
    my ($password, $stored) = @_;
    return 0 if !defined $stored || $stored eq '';
    my @parts = split(/\$/, $stored, -1);
    return 0 if scalar(@parts) != 4;
    my (undef, $iters, $salt, $hexdk) = @parts;
    return 0 if $iters !~ /^\d+$/ || $iters < 1;
    my $dk = _pbkdf2_hex($password // '', $salt, int($iters));
    return 0 if length($dk) != length($hexdk);
    my $diff = 0;
    for my $i (0 .. length($dk) - 1) {
        $diff |= ord(substr($dk, $i, 1)) ^ ord(substr($hexdk, $i, 1));
    }
    return $diff == 0 ? 1 : 0;
}

# PBKDF2-HMAC-SHA256. Implementato con Digest::SHA (core): nessuna
# dipendenza nuova. Restituisce la chiave derivata in esadecimale.
sub _pbkdf2_hex {
    my ($password, $salt, $iters) = @_;
    require Digest::SHA;

    # dkLen = 32 byte = un solo blocco (hLen = 32 per SHA-256)
    my $block = 1;
    my $msg = $salt . pack('N', $block);
    my $u = Digest::SHA::hmac_sha256($msg, $password);
    my $out = $u;
    for (my $i = 1; $i < $iters; $i++) {
        $u = Digest::SHA::hmac_sha256($u, $password);
        # XOR byte per byte: i due valori hanno la stessa lunghezza
        my $x = '';
        for my $j (0 .. length($out) - 1) {
            $x .= chr(ord(substr($out, $j, 1)) ^ ord(substr($u, $j, 1)));
        }
        $out = $x;
    }
    return unpack('H*', $out);
}

1;
