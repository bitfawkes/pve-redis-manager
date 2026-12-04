"""Redazione centralizzata dei segreti nelle risposte API (F-001).

Ogni risposta che può contenere configurazioni, testi, diff o cronologie
DEVE passare da redact() PRIMA della serializzazione JSON. La redazione
avviene nel backend: nessuna dipendenza dal mascheramento JavaScript.

Regole:
- chiavi sensibili nei dict -> '***';
- direttive di autenticazione nei testi (requirepass, masterauth) ->
  '***' (il fatto che la credenziale sia CONFIGURATA resta visibile);
- righe di diff unificato con le stesse direttive -> mascherate;
- nessun'altra informazione viene alterata (i diff restano leggibili).
"""
import re

_SECRET_KEYS = {
    "password", "requirepass", "masterauth", "secret", "token",
    "password_hash", "pve_token", "access_key", "secret_key",
}

# direttive redis.conf che contengono credenziali
_AUTH_DIRECTIVES = ("requirepass", "masterauth")

_DIRECTIVE_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<name>requirepass|masterauth)(?P<sep>\s+)\S.*$",
    re.I | re.M)
_MASK = "***"
REDACT = _MASK


def is_secret_directive(name):
    """True se la direttiva redis.conf contiene una credenziale."""
    return str(name).lower() in _AUTH_DIRECTIVES


def masked_value(value):
    """Valore mascherato per una direttiva segreta.

    None e '' restano come sono (nessuna credenziale da nascondere),
    qualsiasi altro valore diventa '***'."""
    if value is None or value == "":
        return value
    return _MASK

_JSON_MASK = {
    "requirepass": _MASK,
    "masterauth": _MASK,
    "password": _MASK,
    "password_hash": _MASK,
}


def redact_value(value):
    """Mascheratura ricorsiva di strutture Python (dict/list/str)."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in _SECRET_KEYS:
                out[k] = _MASK
            elif k in ("diff_structured", "diff_unified", "old_text",
                       "new_text", "disk_text", "text"):
                out[k] = redact_text(v) if isinstance(v, str) else \
                    redact_value(v)
            else:
                out[k] = redact_value(v)
        return out
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_text(text):
    """Mascheratura delle direttive di autenticazione in un testo config."""
    if not isinstance(text, str):
        return text

    def _sub(m):
        return f"{m.group('indent')}{m.group('name')}{m.group('sep')}{_MASK}"

    return _DIRECTIVE_RE.sub(_sub, text)


def redact(value):
    """Punto di ingresso: applica redact_value a qualunque payload."""
    return redact_value(value)


def mask_json_credentials(payload):
    """Per i payload JSON arbitrari (es. CONFIG GET *): maschera le chiavi
    note di credenziali senza toccare il resto."""
    if isinstance(payload, dict):
        return {k: (_JSON_MASK.get(k, v) if not isinstance(v, (dict, list))
                    else mask_json_credentials(v))
                for k, v in payload.items()}
    if isinstance(payload, list):
        return [mask_json_credentials(v) for v in payload]
    return payload
