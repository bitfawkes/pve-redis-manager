"""Stato aggiornamenti dei pacchetti Redis (apt).

Confronta la versione installata di redis-server con quella candidata da
apt per sapere se c'e' un aggiornamento disponibile. Il risultato viene
memorizzato per qualche minuto: apt-cache policy e' lento e la UI chiama
questo endpoint ad ogni refresh del riepilogo.
"""
import subprocess
import time

CACHE_SECONDS = 300
_cache = {"ts": 0.0, "data": None}


def _run(args, timeout=15):
    try:
        out = subprocess.run(args, capture_output=True, text=True,
                             timeout=timeout)
        if out.returncode == 0:
            return out.stdout
    except Exception:
        pass
    return None


def _installed(pkg):
    out = _run(["dpkg-query", "-W", "-f=${Version}", pkg], timeout=10)
    if out:
        return out.strip()
    return None


def _candidate(pkg):
    out = _run(["apt-cache", "policy", pkg], timeout=20)
    if out:
        for line in out.splitlines():
            if line.strip().startswith("Candidate:"):
                return line.split(":", 1)[1].strip()
    return None


def redis_status(force=False):
    """Ritorna versione installata/candidata e update_available.

    update_available: True = candidata piu' nuova (aggiornamento pronto),
    False = all'ultima versione, None = non determinabile.
    """
    if not force and _cache["data"] is not None and \
            time.time() - _cache["ts"] < CACHE_SECONDS:
        return _cache["data"]

    pkg = "redis-server"
    installed = _installed(pkg)
    candidate = _candidate(pkg)
    update_available = None
    if installed and candidate:
        try:
            r = subprocess.run(
                ["dpkg", "--compare-versions", candidate, "gt", installed],
                timeout=10)
            update_available = r.returncode == 0
        except Exception:
            update_available = None

    data = {
        "package": pkg,
        "installed": installed,
        "candidate": candidate,
        "update_available": update_available,
    }
    _cache["ts"] = time.time()
    _cache["data"] = data
    return data
