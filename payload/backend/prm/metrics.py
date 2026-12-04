"""Collettore metriche per le istanze Redis (Redis INFO + accounting systemd).

Campionamento ogni 30s in SQLite (var/metrics.db), aggregazione temporale
per i grafici della WebUI nativa (ora/giorno/settimana/mese).
"""
import json
import os
import sqlite3
import subprocess
import threading
import time
from contextlib import contextmanager

from . import instances as instmod
from . import paths

DB = os.path.join(paths.VAR, "metrics.db")
INTERVAL = 30            # secondi tra due campionamenti
RETENTION = 32 * 86400   # 32 giorni di campioni grezzi

_lock = threading.Lock()
_thread = None
_last_cpu = {}           # nome -> (ts, CPUUsageNSec)


@contextmanager
def _conn():
    paths.ensure_dirs()
    c = sqlite3.connect(DB, timeout=10)
    try:
        c.execute("PRAGMA journal_mode=WAL")
        yield c
    finally:
        c.close()


def init_db():
    with _conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS samples (
            instance TEXT NOT NULL,
            ts REAL NOT NULL,
            cpu REAL, mem INTEGER, clients INTEGER, ops REAL,
            cmds INTEGER, hits INTEGER, misses INTEGER, keys INTEGER)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_samples ON samples(instance, ts)")
        c.commit()


def _redis_info(name):
    """INFO completo dell'istanza, tollerante agli errori."""
    try:
        inst = instmod.get_instance(name)
        pw = instmod._instance_password(inst)
        cmd = ["redis-cli", "-p", str(inst["port"])]
        env = dict(os.environ)
        if pw:
            env["REDISCLI_AUTH"] = pw  # S04: mai password negli argv
        cmd += ["INFO"]
        r = subprocess.run(cmd, env=env, capture_output=True, text=True,
                           timeout=8)
        if r.returncode != 0:
            return None
        info = {}
        for line in r.stdout.splitlines():
            if ":" in line and not line.startswith("#"):
                k, v = line.split(":", 1)
                info[k.strip()] = v.strip()
        keys = 0
        for k, v in info.items():
            if k.startswith("db") and "keys=" in v:
                try:
                    keys += int(v.split("keys=")[1].split(",")[0])
                except (ValueError, IndexError):
                    pass
        def num(field):
            try:
                return float(info.get(field, 0) or 0)
            except ValueError:
                return 0
        return {
            "mem": int(num("used_memory")),
            "clients": int(num("connected_clients")),
            "ops": num("instantaneous_ops_per_sec"),
            "cmds": int(num("total_commands_processed")),
            "hits": int(num("keyspace_hits")),
            "misses": int(num("keyspace_misses")),
            "keys": keys,
            "role": info.get("role"),
        }
    except Exception:
        return None


def _systemd_cpu(name):
    """Percentuale CPU dall'accounting systemd (delta tra campioni)."""
    global _last_cpu
    unit = instmod._unit_name(name)
    try:
        r = subprocess.run(["systemctl", "show", unit,
                            "-p", "CPUUsageNSec", "-p", "MemoryCurrent"],
                           capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return None
        ns, mem = None, None
        for line in r.stdout.splitlines():
            if line.startswith("CPUUsageNSec="):
                ns = int(line.split("=", 1)[1] or 0)
            elif line.startswith("MemoryCurrent="):
                try:
                    mem = int(line.split("=", 1)[1] or 0)
                except ValueError:
                    mem = None
        now = time.time()
        cpu = None
        if ns is not None:
            prev = _last_cpu.get(name)
            _last_cpu[name] = (now, ns)
            if prev and now > prev[0]:
                delta = max(0, ns - prev[1])
                cores = os.cpu_count() or 1
                cpu = round(delta / ((now - prev[0]) * 1e9) * 100 / cores, 2)
        return cpu, mem
    except Exception:
        return None


def collect():
    """Un giro di campionamento per tutte le istanze attive."""
    init_db()
    now = time.time()
    rows = []
    for name, inst in instmod.list_instances().items():
        try:
            active = instmod.status(name).get("active") == "active"
        except Exception:
            active = False
        if not active:
            continue
        info = _redis_info(name)
        sc = _systemd_cpu(name)
        cpu, mem_sys = (sc or (None, None))
        if info is None and cpu is None:
            continue
        info = info or {}
        rows.append((name, now,
                     cpu if cpu is not None else info.get("cpu"),
                     info.get("mem", mem_sys),
                     info.get("clients"), info.get("ops"), info.get("cmds"),
                     info.get("hits"), info.get("misses"), info.get("keys")))
    if rows:
        with _conn() as c:
            c.executemany(
                "INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
            c.execute("DELETE FROM samples WHERE ts < ?",
                      (now - RETENTION,))
            c.commit()


def cleanup_instance(name):
    """F-012: rimuove le serie metriche di un'istanza eliminata."""
    init_db()
    with _conn() as c:
        c.execute("DELETE FROM samples WHERE instance = ?", (name,))
        c.commit()


def _loop():
    while True:
        try:
            collect()
        except Exception:
            pass
        time.sleep(INTERVAL)


def start_collector():
    """Avvia il collettore in un thread daemon (idempotente)."""
    global _thread
    if _thread and _thread.is_alive():
        return
    _thread = threading.Thread(target=_loop, daemon=True,
                               name="prm-metrics")
    _thread.start()


# Granularità IDENTICA ai dati RRD nativi di PVE (cf AVERAGE):
# ora e giorno a 1 minuto, settimana e mese a 30 minuti.
BUCKETS = {"hour": 60, "day": 60, "week": 1800, "month": 1800}
WINDOW = {"hour": 3600, "day": 86400, "week": 604800, "month": 2592000}


def query(name, timeframe="hour"):
    """Serie temporale aggregata per i grafici.

    B01: il timeframe limita la FINESTRA temporale (ora=1h, giorno=24h,
    settimana=7d, mese=30d), come la semantica dei grafici PVE."""
    init_db()
    bucket = BUCKETS.get(timeframe, 300)
    window = WINDOW.get(timeframe, 3600)
    cutoff = time.time() - window
    with _conn() as c:
        rows = c.execute(
            """SELECT CAST((ts - ?) / ? AS INT) AS b,
                      MIN(ts) as t, AVG(cpu) AS cpu, AVG(mem) AS mem,
                      AVG(clients) AS clients, AVG(ops) AS ops,
                      MAX(cmds) AS cmds, SUM(hits) AS hits,
                      SUM(misses) AS misses, MAX(keys) AS keys
               FROM samples WHERE instance = ? AND ts >= ?
               GROUP BY b ORDER BY t""",
            (0, bucket, name, cutoff)).fetchall()
    points = [{
        "time": r[1], "cpu": round(r[2] or 0, 2) if r[2] is not None else None,
        "mem": r[3], "clients": r[4], "ops": round(r[5] or 0, 1) if r[5] is not None else None,
        "cmds": r[6], "hits": r[7], "misses": r[8], "keys": r[9],
    } for r in rows]
    latest = points[-1] if points else None
    return {"instance": name, "timeframe": timeframe,
            "bucket": bucket, "points": points, "latest": latest}


def overview():
    """Ultimo campione per ogni istanza (dashboard)."""
    init_db()
    active_names = set(instmod.list_instances().keys())
    with _conn() as c:
        rows = c.execute(
            """SELECT s.instance, s.ts, s.cpu, s.mem, s.clients, s.ops,
                      s.cmds, s.keys
               FROM samples s
               JOIN (SELECT instance, MAX(ts) AS mts FROM samples
                     GROUP BY instance) t
                 ON s.instance = t.instance AND s.ts = t.mts
               ORDER BY s.instance""").fetchall()
    return [{"name": r[0], "time": r[1], "cpu": r[2], "mem": r[3],
             "clients": r[4], "ops": r[5], "cmds": r[6], "keys": r[7]}
            for r in rows if r[0] in active_names]
