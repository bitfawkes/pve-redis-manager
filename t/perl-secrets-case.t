#!/usr/bin/perl
# La redazione dei segreti deve essere CASE-INSENSITIVE.
#
# Difetto reale: Secrets::redact_value() e mask_json_credentials()
# confrontavano le chiavi con un hash letterale, sensibile al caso. In un
# payload con "Password", "REQUIREPASS" o "MasterAuth" la credenziale NON
# veniva mascherata e usciva in chiaro nella risposta API.
#
# Il caso non e' teorico: i payload possono arrivare da CONFIG GET, da un
# diff di configurazioni scritte a mano, da un import di file esterni. In
# quei percorsi la capitalizzazione non e' garantita.
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

require PVE::RedisManager::Secrets;

my $M = '***';

# ===========================================================================
# 1. redact(): ogni capitalizzazione di una chiave segreta viene mascherata
# ===========================================================================
for my $key (qw(password requirepass masterauth secret token
                password_hash pve_token access_key secret_key)) {
    my @varianti = ($key, uc($key), ucfirst($key));
    for my $k (@varianti) {
        my $out = PVE::RedisManager::Secrets::redact({ $k => 'VALORE-SEGRETO' });
        is($out->{$k}, $M, "redact: '$k' mascherato");
    }
}

# ===========================================================================
# 2. Chiavi non segrete restano intatte (nessun falso positivo)
# ===========================================================================
{
    my $in = {
        port       => 6379,
        bind       => '127.0.0.1',
        PORT       => 6380,
        maxmemory  => '256mb',
        username   => 'utente',
        secret_notes => 'nota',   # non e' nella lista
    };
    my $out = PVE::RedisManager::Secrets::redact($in);
    is($out->{port}, 6379, 'port intatto');
    is($out->{bind}, '127.0.0.1', 'bind intatto');
    is($out->{PORT}, 6380, 'PORT intatto');
    is($out->{maxmemory}, '256mb', 'maxmemory intatto');
    is($out->{username}, 'utente', 'username intatto (non e\' un segreto)');
}

# ===========================================================================
# 3. Redazione ricorsiva su strutture annidate
# ===========================================================================
{
    my $in = {
        instances => {
            koinium => { REQUIREPASS => 'a', Port => 6400 },
            altra   => { requirepass => 'b', MasterAuth => 'c' },
        },
        lista => [ { PASSWORD => 'd' }, { porta => 1 } ],
    };
    my $out = PVE::RedisManager::Secrets::redact($in);
    is($out->{instances}{koinium}{REQUIREPASS}, $M, 'annidata: REQUIREPASS');
    is($out->{instances}{koinium}{Port}, 6400, 'annidata: Port intatto');
    is($out->{instances}{altra}{requirepass}, $M, 'annidata: requirepass');
    is($out->{instances}{altra}{MasterAuth}, $M, 'annidata: MasterAuth');
    is($out->{lista}[0]{PASSWORD}, $M, 'dentro array: PASSWORD');
    is($out->{lista}[1]{porta}, 1, 'dentro array: campo normale intatto');
}

# ===========================================================================
# 4. mask_json_credentials(): stessa regola
# ===========================================================================
{
    my $in = {
        requirepass   => 'a',
        MASTERAUTH    => 'b',
        MasterAuth    => 'c',
        Password      => 'd',
        PASSWORD_HASH => 'e',
        port          => 6400,
        save          => '900 1',
    };
    my $out = PVE::RedisManager::Secrets::mask_json_credentials($in);
    for my $k (qw(requirepass MASTERAUTH MasterAuth Password PASSWORD_HASH)) {
        is($out->{$k}, $M, "mask_json: '$k' mascherato");
    }
    is($out->{port}, 6400, 'mask_json: port intatto');
    is($out->{save}, '900 1', 'mask_json: save intatto');
}

# ===========================================================================
# 5. redact_text(): direttive mascherate in qualunque capitalizzazione
# ===========================================================================
{
    for my $line ('requirepass abc', 'REQUIREPASS abc', 'RequirePass abc',
                  'masterauth xyz', 'MasterAuth xyz') {
        my $out = PVE::RedisManager::Secrets::redact_text($line);
        like($out, qr/\Q$M\E/, "redact_text: '$line' mascherata");
        unlike($out, qr/abc|xyz/, "redact_text: '$line' non lascia il valore");
    }
    # Il nome della direttiva deve restare leggibile.
    like(PVE::RedisManager::Secrets::redact_text('requirepass abc'),
        qr/^requirepass\s+\*\*\*$/, 'il nome della direttiva resta visibile');
}

# ===========================================================================
# 6. Valori vuoti o assenti su chiavi segrete restano mascherati
# ===========================================================================
# Una chiave segreta presente nel payload viene mascherata sempre: lasciare
# passare '' o undef rivelerebbe comunque l'esistenza della chiave e la sua
# assenza di valore, informazione che non serve al client.
{
    my $out = PVE::RedisManager::Secrets::redact({ requirepass => '', password => undef });
    is($out->{requirepass}, $M, 'stringa vuota mascherata (chiave presente)');
    is($out->{password}, $M, 'undef su chiave segreta viene mascherato');
}

# ===========================================================================
# 7. Diff unificati: array di stringhe e prefissi +/-/spazio
# ===========================================================================
# Difetto reale: redact_value() non toccava gli scalari dentro un ARRAY e
# redact_text() richiedeva la direttiva a inizio riga. Un diff unificato e'
# un array di righe che iniziano con "+", "-" o " ": "requirepass <segreto>"
# usciva in chiaro da ogni risposta che restituisce { diff => [...] }.
{
    my $out = PVE::RedisManager::Secrets::redact({
        new_text => "port 6400\nrequirepass SEGRETO-A\n",
        diff => [
            '+requirepass SEGRETO-A',
            '-requirepass SEGRETO-B',
            ' requirepass SEGRETO-C',
            '+masterauth SEGRETO-D',
            '+port 6400',
            ' port 6400',
        ],
    });

    like($out->{new_text}, qr/requirepass \*\*\*/, 'new_text: mascherato');
    unlike($out->{new_text}, qr/SEGRETO-A/, 'new_text: nessun segreto');

    for my $i (0 .. 3) {
        like($out->{diff}[$i], qr/\*\*\*/, "diff[$i]: mascherato");
        unlike($out->{diff}[$i], qr/SEGRETO-/, "diff[$i]: nessun segreto");
    }
    is($out->{diff}[4], '+port 6400', 'diff: riga normale intatta');
    is($out->{diff}[5], ' port 6400', 'diff: riga di contesto intatta');

    # Il prefisso di diff deve essere conservato: il client lo usa per
    # colorare/leggere la differenza.
    like($out->{diff}[0], qr{^\+requirepass}, 'diff: prefisso + conservato');
    like($out->{diff}[1], qr{^-requirepass}, 'diff: prefisso - conservato');
}

# ===========================================================================
# 8. Nessun falso positivo su direttive dal nome simile
# ===========================================================================
{
    for my $line ('requirement ok', 'port 6379', '+maxmemory 1gb',
                  'masterauth_user x', 'notarequirepass x') {
        is(PVE::RedisManager::Secrets::redact_text($line), $line,
            "nessuna alterazione di '$line'");
    }
}

done_testing();
