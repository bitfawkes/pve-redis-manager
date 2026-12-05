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
        # migrazione 1.3.0: connessioni rifiutate ed errori di risposta
        for col, typ in (("rejected", "INTEGER"), ("errors", "INTEGER")):
            try:
                c.execute(f"ALTER TABLE samples ADD COLUMN {col} {typ}")
            except Exception:
                pass
        c.execute("CREATE INDEX IF NOT EXISTS idx_samples ON samples(instance, ts)")
        c.execute("""CREATE TABLE IF NOT EXISTS alerts (
            instance TEXT NOT NULL,
            code TEXT NOT NULL,
            level TEXT NOT NULL,
            message TEXT,
            detail TEXT,
            first_ts REAL NOT NULL,
            last_ts REAL NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (instance, code))""")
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
            "rejected": int(num("rejected_connections")),
            "errors": int(num("total_error_replies")),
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
                     info.get("hits"), info.get("misses"), info.get("keys"),
                     info.get("rejected"), info.get("errors")))
    if rows:
        with _conn() as c:
            c.executemany(
                "INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            c.execute("DELETE FROM samples WHERE ts < ?",
                      (now - RETENTION,))
            c.commit()


def cleanup_instance(name):
    """F-012: rimuove le serie metriche di un'istanza eliminata."""
    init_db()
    with _conn() as c:
        c.execute("DELETE FROM samples WHERE instance = ?", (name,))
        c.execute("DELETE FROM alerts WHERE instance = ?", (name,))
        c.commit()


# ---------------------------------------------------------------------------
# Allarmi di persistenza (health.check) registrati con transizioni
# ---------------------------------------------------------------------------
def record_alerts(instance, alerts):
    """Aggiorna lo stato degli allarmi e segnala le transizioni nel log."""
    now = time.time()
    codes = {a["code"] for a in alerts if a.get("level") != "info"}
    new_codes, resolved = [], []
    with _conn() as c:
        for a in alerts:
            if a.get("level") == "info":
                continue
            row = c.execute(
                "SELECT active FROM alerts WHERE instance=? AND code=?",
                (instance, a["code"])).fetchone()
            if row is None:
                new_codes.append(a)
                c.execute(
                    "INSERT INTO alerts VALUES (?,?,?,?,?,?,?,1)",
                    (instance, a["code"], a["level"], a.get("message"),
                     a.get("detail"), now, now))
            else:
                c.execute(
                    "UPDATE alerts SET level=?, message=?, detail=?, "
                    "last_ts=?, active=1 WHERE instance=? AND code=?",
                    (a["level"], a.get("message"), a.get("detail"), now,
                     instance, a["code"]))
        # allarmi non più presenti: risolti
        active_rows = c.execute(
            "SELECT code, message FROM alerts WHERE instance=? AND active=1",
            (instance,)).fetchall()
        for code, message in active_rows:
            if code not in codes:
                resolved.append({"code": code, "message": message})
                c.execute(
                    "UPDATE alerts SET active=0, last_ts=? "
                    "WHERE instance=? AND code=?", (now, instance, code))
        c.commit()
    _log_transitions(instance, new_codes, resolved)


def _log_transitions(instance, new_codes, resolved):
    try:
        from .storage import get_store
        st = get_store()
        for a in new_codes:
            st.log_event("error" if a["level"] == "critical" else "warning",
                         f"istanza '{instance}': allarme persistenza "
                         f"{a['code']} attivo — {a.get('message')}")
        for r in resolved:
            st.log_event("info",
                         f"istanza '{instance}': allarme persistenza "
                         f"{r['code']} risolto")
    except Exception:
        pass


def list_alerts():
    """Allarmi attualmente attivi (per API/GUI)."""
    init_db()
    with _conn() as c:
        rows = c.execute(
            "SELECT instance, code, level, message, detail, first_ts, last_ts "
            "FROM alerts WHERE active=1 ORDER BY instance, code").fetchall()
    return [{"instance": r[0], "code": r[1], "level": r[2],
             "message": r[3], "detail": r[4], "first_ts": r[5],
             "last_ts": r[6]} for r in rows]


_health_counter = 0
HEALTH_EVERY = 10  # cicli collect (30s) -> valutazione ogni 5 minuti


def health_cycle():
    """Valuta la salute della persistenza e registra gli allarmi."""
    from . import health as healthmod
    for name in list(instmod.list_instances().keys()):
        try:
            if instmod.status(name).get("active") != "active":
                continue
            h = healthmod.check(name)
            record_alerts(name, h.get("alerts", []))
        except Exception:
            continue


def _loop():
    global _health_counter
    while True:
        try:
            collect()
            _health_counter += 1
            if _health_counter % HEALTH_EVERY == 0:
                health_cycle()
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
                      SUM(misses) AS misses, MAX(keys) AS keys,
                      MAX(rejected) AS rejected, MAX(errors) AS errors
               FROM samples WHERE instance = ? AND ts >= ?
               GROUP BY b ORDER BY t""",
            (0, bucket, name, cutoff)).fetchall()
    points = [{
        "time": r[1], "cpu": round(r[2] or 0, 2) if r[2] is not None else None,
        "mem": r[3], "clients": r[4], "ops": round(r[5] or 0, 1) if r[5] is not None else None,
        "cmds": r[6], "hits": r[7], "misses": r[8], "keys": r[9],
        "rejected": r[10], "errors": r[11],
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
