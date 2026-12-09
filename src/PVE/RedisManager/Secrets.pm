package PVE::RedisManager::Secrets;

# Redazione centralizzata dei segreti nelle risposte API (F-001).
# Porting 1:1 di prm/secrets.py.
#
# Ogni risposta che può contenere configurazioni, testi, diff o cronologie
# DEVE passare da redact() PRIMA della serializzazione JSON.
#
# Regole:
#  - chiavi sensibili nei dict -> '***';
#  - direttive di autenticazione nei testi (requirepass, masterauth) -> '***'
#    (il fatto che la credenziale sia CONFIGURATA resta visibile);
#  - righe di diff unificato con le stesse direttive -> mascherate;
#  - nessun'altra informazione viene alterata (i diff restano leggibili).

use strict;
use utf8;
use warnings;

my %SECRET_KEYS = map { $_ => 1 } qw(
    password requirepass masterauth secret token
    password_hash pve_token access_key secret_key
);

# Verifica di una chiave segreta in modo CASE-INSENSITIVE.
# Difetto reale: il confronto era sensibile al caso, quindi in un payload
# JSON con "Password" o "REQUIREPASS" la credenziale NON veniva mascherata
# e finiva in chiaro nella risposta API. Redis stesso espone i nomi delle
# direttive in minuscolo, ma il payload puo' arrivare da qualunque fonte
# (CONFIG GET, diff, import di configurazioni scritte a mano).
sub is_secret_key {
    my ($k) = @_;
    return 0 if !defined $k;
    return $SECRET_KEYS{ lc "$k" } ? 1 : 0;
}

my @AUTH_DIRECTIVES = qw(requirepass masterauth);

use constant MASK => '***';

# Direttive redis.conf che contengono credenziali
sub is_secret_directive {
    my ($name) = @_;
    my $l = lc(defined $name ? $name : '');
    return 0 if $l eq '';
    for my $d (@AUTH_DIRECTIVES) {
        return 1 if $d eq $l;
    }
    return 0;
}

# Valore mascherato per una direttiva segreta.
# undef e '' restano come sono (nessuna credenziale da nascondere).
sub masked_value {
    my ($value) = @_;
    return $value if !defined $value || $value eq '';
    return MASK;
}

# Mascheratura delle direttive di autenticazione in un testo config.
sub redact_text {
    my ($text) = @_;
    return $text if !defined $text;
    $text =~ s{^(?<pre>[ \t]*[-+ ]?[ \t]*)(?<name>requirepass|masterauth)(?<sep>\s+)\S.*$}
              {$+{pre} . $+{name} . $+{sep} . MASK}egmi;
    return $text;
}

my %TEXT_KEYS = map { $_ => 1 } qw(
    diff_structured diff_unified old_text new_text disk_text text
);

# Anche le chiavi di testo vanno riconosciute senza distinzione di caso,
# per lo stesso motivo di is_secret_key.
sub is_text_key {
    my ($k) = @_;
    return 0 if !defined $k;
    return $TEXT_KEYS{ lc "$k" } ? 1 : 0;
}

# Mascheratura ricorsiva di strutture (hash/array/scalare).
sub redact_value {
    my ($value) = @_;
    my $r = ref($value);
    if ($r eq 'HASH') {
        my %out;
        for my $k (keys %$value) {
            my $v = $value->{$k};
            if (is_secret_key($k)) {
                $out{$k} = MASK;
            } elsif (is_text_key($k)) {
                $out{$k} = ref($v) ? redact_value($v) : redact_text($v);
            } else {
                $out{$k} = redact_value($v);
            }
        }
        return \%out;
    }
    if ($r eq 'ARRAY') {
        # Difetto reale: gli array di stringhe non venivano redatti. La
        # redazione scattava solo per chiavi in %TEXT_KEYS, ma un diff
        # unificato e' un ARRAY di righe: "requirepass <segreto>" usciva in
        # chiaro dalle risposte che restituiscono { diff => [...] }.
        # Ogni scalare dentro un array viene trattato come testo.
        return [ map { ref($_) ? redact_value($_) : redact_text($_) } @$value ];
    }
    if (!$r) {
        return redact_text($value) if defined $value;
        return $value;
    }
    return $value;    # altri riferimenti invariati
}

# Punto di ingresso: applica redact_value a qualunque payload.
sub redact {
    my ($value) = @_;
    return redact_value($value);
}

my %JSON_MASK = (
    requirepass => MASK,
    masterauth  => MASK,
    password    => MASK,
    password_hash => MASK,
);

# Lookup case-insensitive delle chiavi da mascherare (vedi is_secret_key).
sub _json_mask_for {
    my ($k) = @_;
    return undef if !defined $k;
    return $JSON_MASK{ lc "$k" };
}

# Per i payload JSON arbitrari (es. CONFIG GET *): maschera le chiavi note
# di credenziali senza toccare il resto.
sub mask_json_credentials {
    my ($payload) = @_;
    my $r = ref($payload);
    if ($r eq 'HASH') {
        my %out;
        for my $k (keys %$payload) {
            my $v = $payload->{$k};
            if (ref($v) eq 'HASH' || ref($v) eq 'ARRAY') {
                $out{$k} = mask_json_credentials($v);
            } else {
                my $mask = _json_mask_for($k);
                $out{$k} = defined $mask ? $mask : $v;
            }
        }
        return \%out;
    }
    if ($r eq 'ARRAY') {
        return [ map { mask_json_credentials($_) } @$payload ];
    }
    if (!$r && defined $payload) {
        # Anche qui: un array di righe di configurazione (es. CONFIG GET
        # nella forma [k1,v1,k2,v2]) deve essere mascherato.
        return redact_text($payload);
    }
    return $payload;
}

1;
