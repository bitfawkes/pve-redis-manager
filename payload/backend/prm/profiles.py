"""Profili Redis personalizzabili: modelli iniziali, non configurazioni obbligatorie.

Ogni profilo è un insieme di direttive con metadati. Applicazione con merge:
mai si cancellano direttive non in conflitto, mai si toccano personalizzazioni.
"""
import json
import os
import time

from . import lock
from . import paths
from .redisconf import RedisConf
from .diff import structured_diff, unified_diff
from .storage import get_store

PROFILE_CATEGORIES = ["cache", "standard", "general", "high-throughput",
                      "high-durability", "streams", "backend", "accounting",
                      "mining", "trading", "custom"]

# ---------------------------------------------------------------------------
# Profili built-in (modelli iniziali espandibili/modificabili dall'admin)
# ---------------------------------------------------------------------------
BUILTIN_PROFILES = {
    "cache": {
        "name": "Cache", "category": "cache",
        "description": "Ottimizzato per caching volatile: evizione LRU, RDB ridotto, no AOF.",
        "directives": {
            "maxmemory": "1gb", "maxmemory-policy": "allkeys-lru",
            "save": "", "appendonly": "no", "appendfsync": "everysec",
            "maxclients": "20000", "tcp-keepalive": "300", "timeout": "0",
            "lazyfree-lazy-eviction": "yes", "active-expire-effort": "4",
            "io-threads": "4", "io-threads-do-reads": "no",
            "stop-writes-on-bgsave-error": "no",
            "latency-monitor-threshold": "0",
        },
    },
    "standard": {
        "name": "Standard", "category": "standard",
        "description": "Standard: RDB configurabile e AOF con appendfsync everysec.",
        "directives": {
            "maxmemory": "512mb", "maxmemory-policy": "noeviction",
            "save": "900 1 300 10", "appendonly": "yes",
            "appendfsync": "everysec",
            "auto-aof-rewrite-percentage": "100",
            "auto-aof-rewrite-min-size": "64mb",
            "aof-use-rdb-preamble": "yes",
            "stop-writes-on-bgsave-error": "yes",
            "maxclients": "10000", "tcp-keepalive": "300", "timeout": "0",
            "slowlog-log-slower-than": "10000", "slowlog-max-len": "128",
        },
    },
    "general": {
        "name": "General purpose", "category": "general",
        "description": "Equilibrio tra prestazioni e durabilità. Punto di partenza standard.",
        "directives": {
            "maxmemory": "512mb", "maxmemory-policy": "noeviction",
            "save": "900 1 300 10", "appendonly": "yes", "appendfsync": "everysec",
            "auto-aof-rewrite-percentage": "100", "auto-aof-rewrite-min-size": "64mb",
            "maxclients": "10000", "tcp-keepalive": "300", "timeout": "0",
            "slowlog-log-slower-than": "10000", "slowlog-max-len": "128",
            "notify-keyspace-events": "", "latency-monitor-threshold": "0",
        },
    },
    "high-throughput": {
        "name": "High throughput", "category": "high-throughput",
        "description": "Massime operazioni al secondo: io-threads, no AOF, snapshot rari.",
        "directives": {
            "maxmemory": "2gb", "maxmemory-policy": "noeviction",
            "save": "3600 1", "appendonly": "no",
            "io-threads": "8", "io-threads-do-reads": "yes",
            "tcp-backlog": "65536", "maxclients": "50000",
            "stop-writes-on-bgsave-error": "no",
            "rdbcompression": "no",
            "client-output-buffer-limit": "normal 0 0 0",
        },
    },
    "high-durability": {
        "name": "High durability", "category": "high-durability",
        "description": "Massima durabilità: AOF fsync always, RDB frequente.",
        "directives": {
            "appendonly": "yes", "appendfsync": "always",
            "save": "300 1", "stop-writes-on-bgsave-error": "yes",
            "rdbchecksum": "yes", "rdbcompression": "yes",
            "aof-use-rdb-preamble": "yes",
            "auto-aof-rewrite-percentage": "100", "auto-aof-rewrite-min-size": "64mb",
            "no-appendfsync-on-rewrite": "no",
            "repl-diskless-sync": "yes", "repl-diskless-sync-delay": "5",
        },
    },
    "streams": {
        "name": "Streams", "category": "streams",
        "description": "Ottimizzato per Redis Streams: nodi stream grandi, durabilità bilanciata.",
        "directives": {
            "stream-node-max-bytes": "16kb", "stream-node-max-entries": "1000",
            "appendonly": "yes", "appendfsync": "everysec",
            "maxmemory": "1gb", "maxmemory-policy": "noeviction",
            "auto-aof-rewrite-percentage": "100", "auto-aof-rewrite-min-size": "64mb",
            "notify-keyspace-events": "KEx",
            "list-max-listpack-size": "1kb",
        },
    },
    "backend": {
        "name": "Backend", "category": "backend",
        "description": "Backend applicativo: buona durabilità, chiavi persistenti.",
        "directives": {
            "appendonly": "yes", "appendfsync": "everysec",
            "save": "900 1 300 10", "maxmemory": "512mb",
            "maxmemory-policy": "volatile-lru",
            "auto-aof-rewrite-percentage": "100", "auto-aof-rewrite-min-size": "64mb",
            "slowlog-log-slower-than": "10000", "slowlog-max-len": "256",
            "timeout": "300", "tcp-keepalive": "300",
        },
    },
    "accounting": {
        "name": "Accounting", "category": "accounting",
        "description": "Dati contabili: massima durabilità e protezione da scritture perse.",
        "directives": {
            "appendonly": "yes", "appendfsync": "always",
            "stop-writes-on-bgsave-error": "yes",
            "save": "60 1", "maxmemory-policy": "noeviction",
            "no-appendfsync-on-rewrite": "no",
            "aof-load-truncated": "no",
            "auto-aof-rewrite-min-size": "32mb",
        },
    },
    "mining": {
        "name": "Mining", "category": "mining",
        "description": "Coda lavoro mining: latenza minima, persistenza ridotta.",
        "directives": {
            "maxmemory": "256mb", "maxmemory-policy": "allkeys-lru",
            "appendonly": "no", "save": "",
            "timeout": "60", "tcp-keepalive": "60",
            "stop-writes-on-bgsave-error": "no",
            "slowlog-log-slower-than": "2000",
            "lazyfree-lazy-eviction": "yes",
        },
    },
    "trading": {
        "name": "Trading", "category": "trading",
        "description": "Dati di mercato: bassa latenza, TTL aggressivi.",
        "directives": {
            "maxmemory": "1gb", "maxmemory-policy": "volatile-lfu",
            "appendonly": "yes", "appendfsync": "everysec",
            "save": "900 1", "tcp-keepalive": "60", "timeout": "0",
            "latency-monitor-threshold": "100", "latency-tracking": "yes",
            "slowlog-log-slower-than": "5000",
            "active-expire-effort": "6",
        },
    },
}


def _seed_builtins():
    with lock.locked_store() as st:
        if "profiles" not in st.data:
            st.data["profiles"] = {}
        seeded = False
        for pid, prof in BUILTIN_PROFILES.items():
            if pid not in st.data["profiles"]:
                st.data["profiles"][pid] = {
                    "id": pid, "name": prof["name"], "category": prof["category"],
                    "description": prof["description"],
                    "directives": dict(prof["directives"]),
                    "builtin": True, "created": _now(),
                }
                seeded = True
        if seeded:
            st.save()


def list_profiles():
    _seed_builtins()
    st = get_store()
    return dict(sorted(st.data["profiles"].items()))


def get_profile(pid):
    profs = list_profiles()
    if pid not in profs:
        raise RuntimeError(f"profilo '{pid}' non trovato")
    return profs[pid]


def create_profile(spec):
    with lock.locked_store() as st:
        profs = list_profiles()
        pid = spec.get("id") or _slug(spec["name"])
        if pid in profs:
            raise RuntimeError(f"profilo '{pid}' già esistente")
        prof = {
            "id": pid, "name": spec["name"],
            "category": spec.get("category", "custom"),
            "description": spec.get("description", ""),
            "directives": dict(spec.get("directives", {})),
            "builtin": False, "created": _now(),
        }
        st.data["profiles"][pid] = prof
        st.save()
        st.log_event("info", f"profilo '{pid}' creato")
        return prof


def update_profile(pid, spec):
    with lock.locked_store() as st:
        profs = list_profiles()
        if pid not in profs:
            raise RuntimeError(f"profilo '{pid}' non trovato")
        prof = profs[pid]
        for k in ("name", "category", "description"):
            if k in spec and spec[k] is not None:
                prof[k] = spec[k]
        if "directives" in spec and spec["directives"] is not None:
            # merge: le direttive non incluse nel patch restano
            for k, v in spec["directives"].items():
                prof["directives"][k] = v
        if "remove_directives" in spec:
            for k in spec["remove_directives"]:
                prof["directives"].pop(k, None)
        st.save()
        st.log_event("info", f"profilo '{pid}' aggiornato")
        return prof


def delete_profile(pid):
    with lock.locked_store() as st:
        if pid not in st.data["profiles"]:
            raise RuntimeError(f"profilo '{pid}' non trovato")
        del st.data["profiles"][pid]
        st.save()
        st.log_event("warning", f"profilo '{pid}' rimosso")
        return True


def duplicate_profile(pid, new_name=None):
    with lock.locked_store() as st:
        if pid not in st.data["profiles"]:
            raise RuntimeError(f"profilo '{pid}' non trovato")
        prof = st.data["profiles"][pid]
        base = new_name or f"{prof['name']} (copia)"
        npid = _slug(base)
        i = 2
        while npid in st.data["profiles"]:
            npid = f"{_slug(base)}-{i}"
            i += 1
        new = json.loads(json.dumps(prof))
        new.update({"id": npid, "name": new_name or base, "builtin": False,
                    "created": _now()})
        st.data["profiles"][npid] = new
        st.save()
        return new


def export_profile(pid):
    prof = get_profile(pid)
    return json.dumps(prof, indent=2)


def import_profile(text):
    prof = json.loads(text)
    if "id" not in prof or "directives" not in prof:
        raise RuntimeError("formato profilo non valido (attesi id e directives)")
    with lock.locked_store() as st:
        pid = prof["id"]
        prof["builtin"] = False
        prof["created"] = _now()
        if pid in st.data["profiles"]:
            raise RuntimeError(f"profilo '{pid}' già esistente: duplicare o rinominare prima dell'import")
        st.data["profiles"][pid] = prof
        st.save()
        return prof


def compare_profiles(a, b):
    pa, pb = get_profile(a), get_profile(b)
    names = sorted(set(pa["directives"]) | set(pb["directives"]))
    out = {"added": [], "removed": [], "changed": [], "unchanged": []}
    for n in names:
        va, vb = pa["directives"].get(n), pb["directives"].get(n)
        if n not in pb["directives"]:
            out["removed"].append({"name": n, "a": va})
        elif n not in pa["directives"]:
            out["added"].append({"name": n, "b": vb})
        elif va != vb:
            out["changed"].append({"name": n, "a": va, "b": vb})
        else:
            out["unchanged"].append({"name": n, "value": va})
    return out


def apply_profile_to_text(conf_text, pid_or_profile, mode="conflict"):
    """Applica un profilo a un testo di configurazione.

    mode: "conflict" (non sovrascrive valori differenti già presenti),
          "overwrite" (il profilo vince), "skip" (vince la config attuale).
    Ritorna (nuovo_testo, conflitti)."""
    if isinstance(pid_or_profile, str):
        prof = get_profile(pid_or_profile)
    else:
        prof = pid_or_profile
    conf = RedisConf(text=conf_text)
    conflicts = []
    for name, value in prof["directives"].items():
        current = conf.get(name)
        value_str = str(value)
        if value_str == "":
            # A05: valore vuoto esplicito (es. 'save' senza snapshot): si
            # scrive come "" quotato, valido per il file e per CONFIG SET
            value_str = '""'
        if current is None:
            conf.set(name, value_str)
        elif current != value_str and current != "":
            conflicts.append({"name": name, "current": current, "profile": value})
            if mode == "overwrite":
                conf.set(name, value_str)
        elif current == "" and value_str != '""' and mode == "overwrite":
            conf.set(name, value_str)
    return conf.text(), conflicts


def apply_profile(instance_name, pid, mode="conflict"):
    """Applica un profilo all'istanza (solo disco); l'effettiva applicazione
    al runtime passa dal change management."""
    if mode not in ("conflict", "overwrite", "skip"):
        raise RuntimeError(f"modalità '{mode}' non valida "
                           f"(conflict|overwrite|skip)")
    from . import instances
    inst = instances.get_instance(instance_name)
    with open(inst["conf_path"]) as f:
        text = f.read()
    new_text, conflicts = apply_profile_to_text(text, pid, mode=mode)
    prof = get_profile(pid)
    diff = unified_diff(text, new_text, a_label="attuale", b_label=f"profilo {pid}")
    return {"new_text": new_text, "conflicts": conflicts, "diff": diff,
            "profile": {"id": pid, "name": prof["name"]},
            "overwritten": mode == "overwrite" and len(conflicts) > 0}


def _slug(s):
    out = "".join(c if c.isalnum() else "-" for c in s.lower()).strip("-")
    return out or "profilo"


# ---------------------------------------------------------------------------
# Verifica conformità: il profilo richiesto DEVE corrispondere alla
# configurazione realmente applicata (disco + runtime attivo).
# ---------------------------------------------------------------------------
PERSISTENCE_INVARIANTS = (
    # (direttiva, valore atteso nel profilo, check runtime)
    ("appendonly", "yes", "aof_enabled == 1"),
    ("appendonly", "no", "aof_enabled == 0"),
)


def check_profile_conformance(instance_name):
    """Confronta profilo dichiarato, configurazione su disco e runtime.

    Ritorna {profile, status, checks, mismatches}:
    - status: 'none' (nessun profilo), 'conforme', 'drift'
    - checks: elenco direttive del profilo con expected/disk/active
    """
    from . import instances
    from .redisconf import normalize_redis_value, RedisConf
    inst = instances.get_instance(instance_name)
    pid = inst.get("profile")
    if not pid:
        return {"instance": instance_name, "profile": None,
                "status": "none", "checks": [], "mismatches": []}
    prof = get_profile(pid)
    active = None
    running = instances.status(instance_name).get("active") == "active"
    if running:
        try:
            active = instances.live_config(instance_name)
        except Exception:
            active = None
    with open(inst["conf_path"]) as f:
        disk_text = f.read()
    disk = RedisConf(text=disk_text)
    checks, mismatches = [], []
    for name, value in sorted(prof["directives"].items()):
        expected = normalize_redis_value(name, str(value))
        disk_v = disk.get(name)
        disk_n = (normalize_redis_value(name, disk_v)
                  if disk_v is not None else None)
        act_n = (normalize_redis_value(name, active.get(name))
                 if active and active.get(name) is not None else None)
        item = {"name": name, "expected": expected,
                "disk": disk_n, "active": act_n}
        ok = disk_n == expected
        if running and act_n is not None:
            ok = ok and act_n == expected
        item["ok"] = ok
        checks.append(item)
        if not ok:
            mismatches.append({
                "name": name, "expected": expected,
                "disk": disk_n, "active": act_n,
                "message": (f"profilo '{pid}' richiede {name}={value}: "
                             f"disco={disk_n}" +
                             (f", attivo={act_n}" if act_n is not None else "")),
            })
    # invarianti di persistenza sul runtime (AOF reale)
    if running and active is not None:
        try:
            info = instances.live_info(instance_name) or {}
        except Exception:
            info = {}
        for dname, dval, check in PERSISTENCE_INVARIANTS:
            pv = prof["directives"].get(dname)
            if pv is not None and str(pv).lower() == dval:
                aof = int((info.get("aof_enabled") or "0"))
                want = int(check.split("== ")[1])
                if aof != want:
                    mismatches.append({
                        "name": "aof_enabled", "expected": want,
                        "active": aof,
                        "message": (f"profilo '{pid}' richiede "
                                     f"{dname}={dval} ma aof_enabled={aof}"),
                    })
    status = "conforme" if not mismatches else "drift"
    return {"instance": instance_name, "profile": pid,
            "profile_name": prof.get("name", pid),
            "status": status, "checks": checks,
            "mismatches": mismatches}


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")
