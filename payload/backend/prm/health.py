"""Salute della persistenza delle istanze Redis: RDB, AOF, fsync, spazio.

Controlli NON distruttivi eseguiti su richiesta (API/GUI) e periodicamente
dal collettore metriche:
- stato BGSAVE/AOF (INFO persistence): errori -> allarme critico;
- coerenza appendonly (configurazione vs aof_enabled reale);
- rischio perdita dati (scritture non salvate da troppo tempo senza AOF);
- spazio insufficiente per snapshot/AOF (disco + margine 2x maxmemory);
- probe di fsync nella directory dati (durevolezza reale del filesystem);
- filesystem non adatto alla durabilità (tmpfs/overlay/nfs) con
  appendfsync always;
- marker di errori di recovery nel log dell'istanza.
"""
import os
import re
import shutil
import subprocess
import tempfile
import time

from . import instances
from . import lock
from . import paths

LOG_ERROR_MARKERS = (
    "Bad file format reading the append only file",
    "Error reading the append only file",
    "Unexpected end of file reading the append only file",
    "Short read or OOM loading DB",
    "Can't open the append-only file",
    "Fatal error loading the DB",
    "Error moving temp append only file",
    "Failed opening the RDB file",
    # NB: NON usare "Background append only file rewriting" da solo: la stessa
    # stringa compare nel log anche per il SUCCESSO ("... rewriting started by
    # pid N"). Solo gli esiti negativi sono errori.
    "Background append only file rewriting failed",
    "Background AOF rewrite terminated with error",
    "Background saving error",
    "Background saving terminated with error",
    "Aborting the rewrite because the write failed",
    "MISCONF Redis is configured to save RDB snapshots",
)

NON_DURABLE_FS = ("tmpfs", "ramfs", "nfs", "nfs4", "overlay", "fuse",
                  "fuse.sshfs", "cifs")

# livelli: info < warning < critical
_RANK = {"info": 0, "warning": 1, "critical": 2}


def _cli(inst, *args, timeout=10):
    cmd = ["redis-cli", "-p", str(inst["port"])] + list(args)
    env = dict(os.environ)
    pw = instances._instance_password(inst)
    if pw:
        env["REDISCLI_AUTH"] = pw  # S04: mai password negli argv
    return subprocess.run(cmd, env=env, capture_output=True, text=True,
                          timeout=timeout)


def _info_dict(name):
    inst = instances.get_instance(name)
    r = _cli(inst, "INFO", timeout=10)
    if r.returncode != 0:
        return None
    info = {}
    for line in r.stdout.splitlines():
        if ":" in line and not line.startswith("#"):
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    return info


def _num(info, field, default=0):
    try:
        return float(info.get(field, default) or default)
    except ValueError:
        return default


def _fs_of(data_dir):
    """Filesystem type del mount che contiene data_dir (da /proc/mounts)."""
    best = None
    try:
        with open("/proc/mounts") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mp = parts[1].replace("\\040", " ")
                if (data_dir + os.sep).startswith(mp + os.sep) or data_dir == mp:
                    if best is None or len(mp) > len(best[0]):
                        best = (mp, parts[2])
    except OSError:
        return None
    return best


def _fsync_probe(data_dir):
    """Scrive e sincronizza un file di prova: latenza e esito del fsync."""
    try:
        os.makedirs(data_dir, exist_ok=True)
        fd, p = tempfile.mkstemp(prefix=".prm-fsync-probe-", dir=data_dir)
        try:
            os.write(fd, b"x" * 4096)
            t0 = time.monotonic()
            os.fsync(fd)
            dt = (time.monotonic() - t0) * 1000.0
            return {"ok": True, "latency_ms": round(dt, 2)}
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(p)
            except OSError:
                pass
    except OSError as e:
        return {"ok": False, "error": str(e)}


def _log_recovery_markers(inst):
    logfile = inst.get("log_dir") and os.path.join(inst["log_dir"],
                                                   inst["name"] + ".log")
    if not logfile or not os.path.isfile(logfile):
        return []
    try:
        with open(logfile, "rb") as f:
            f.seek(0, os.SEEK_END)
            end = f.tell()
            f.seek(max(0, end - 65536))
            tail = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    return [m for m in LOG_ERROR_MARKERS if m in tail]


def check(name):
    """Valutazione completa della persistenza dell'istanza (sola lettura)."""
    with lock.locked_store():
        inst = instances.get_instance(name)
        active = instances.status(name).get("active") == "active"
        alerts = []
        out = {
            "instance": name, "active": active,
            "rdb": {}, "aof": {}, "space": {}, "fsync": {},
            "alerts": alerts,
        }
        info = _info_dict(name) if active else None

        def add(code, level, message, detail=None):
            alerts.append({"code": code, "level": level, "message": message,
                           "detail": detail})

        if not active:
            add("PRS-007", "info", "istanza non attiva: persistenza non valutabile")
            out["status"] = "unknown"
            return out

        # --- RDB ---
        out["rdb"] = {
            "rdb_last_bgsave_status": info.get("rdb_last_bgsave_status"),
            "rdb_changes_since_last_save": int(_num(info, "rdb_changes_since_last_save")),
            "rdb_last_save_time": info.get("rdb_last_save_time"),
            "rdb_bgsave_in_progress": info.get("rdb_bgsave_in_progress"),
        }
        if info.get("rdb_last_bgsave_status") == "err":
            add("PRS-001", "critical",
                "errore BGSAVE RDB: i backup/snapshot falliscono",
                f"rdb_last_bgsave_status={info.get('rdb_last_bgsave_status')}")

        # --- AOF ---
        out["aof"] = {
            "aof_enabled": info.get("aof_enabled"),
            "aof_last_write_status": info.get("aof_last_write_status"),
            "aof_last_bgrewrite_status": info.get("aof_last_bgrewrite_status"),
            "aof_current_size": info.get("aof_current_size"),
        }
        if info.get("aof_last_write_status") == "err":
            add("PRS-002", "critical",
                "errore di scrittura/fsync AOF: scritture a rischio",
                f"aof_last_write_status={info.get('aof_last_write_status')}")
        if info.get("aof_last_bgrewrite_status") == "err":
            add("PRS-003", "critical",
                "errore BGREWRITEAOF: riscrittura AOF fallita",
                f"aof_last_bgrewrite_status={info.get('aof_last_bgrewrite_status')}")
        try:
            cfg = instances.live_config(name)
        except Exception:
            cfg = {}
        if cfg:
            want_aof = str(cfg.get("appendonly", "no")).lower() == "yes"
            have_aof = str(info.get("aof_enabled", "0")) == "1"
            if want_aof and not have_aof:
                add("PRS-005", "warning",
                    "appendonly=yes in configurazione ma AOF non attivo a runtime",
                    "aof_enabled=0 (riavvio necessario o AOF non caricato)")
            if not want_aof and have_aof:
                add("PRS-005", "warning",
                    "AOF attivo a runtime ma appendonly=no in configurazione")
            out["aof"]["appendfsync"] = cfg.get("appendfsync")
            out["aof"]["appendonly_configured"] = cfg.get("appendonly")
        # rischio perdita dati: scritture non salvate e nessun AOF
        if not _num(info, "aof_enabled") and \
                _num(info, "rdb_changes_since_last_save") > 0:
            try:
                last = float(info.get("rdb_last_save_time") or 0)
                age = time.time() - last if last else 0
            except ValueError:
                age = 0
            if age > 6 * 3600:
                add("PRS-006", "warning",
                    "scritture non salvate da >6h e AOF disattivo: rischio perdita dati",
                    f"rdb_changes_since_last_save={info.get('rdb_changes_since_last_save')}, "
                    f"ultimo salvataggio {int(age // 3600)}h fa")

        # --- Spazio su disco (margine per snapshot/AOF) ---
        data_dir = inst.get("data_dir") or ""
        maxmem = int(_num(info, "maxmemory"))
        if data_dir and os.path.isdir(data_dir):
            try:
                u = shutil.disk_usage(data_dir)
                out["space"] = {"total": u.total, "used": u.used,
                                "free": u.free}
                needed = max(1024 ** 3, 2 * (maxmem or 0))
                if u.free < needed:
                    add("PRS-004", "critical",
                        "spazio insufficiente per snapshot/AOF",
                        f"free={u.free // 1024**2}M, richiesto ~{needed // 1024**2}M "
                        f"(2x maxmemory)")
                elif u.free < 2 * needed:
                    add("PRS-004", "warning",
                        "spazio ridotto per snapshot/AOF",
                        f"free={u.free // 1024**2}M, margine consigliato "
                        f"{2 * needed // 1024**2}M")
                elif u.total and u.free < u.total * 0.10:
                    add("PRS-004", "warning",
                        "spazio libero sotto il 10% del filesystem",
                        f"free={u.free // 1024**2}M / total={u.total // 1024**2}M")
            except OSError as e:
                out["space"] = {"error": str(e)}

        # --- Durabilità reale: fs + probe di fsync (mai RPO 0 per fede) ---
        fs = _fs_of(data_dir) if data_dir else None
        out["fsync"] = {"filesystem": fs[1] if fs else None,
                        "mountpoint": fs[0] if fs else None}
        fsync_policy = (cfg or {}).get("appendfsync") or info.get("appendfsync")
        out["fsync"]["appendfsync"] = fsync_policy
        if fsync_policy == "always" and fs and fs[1] in NON_DURABLE_FS:
            add("PRS-010", "warning",
                "appendfsync=always su filesystem non durevole: nessuna "
                "garanzia contro la perdita di alimentazione",
                f"fstype={fs[1]} su {fs[0]}")
        if fsync_policy == "always":
            probe = _fsync_probe(data_dir)
            out["fsync"]["probe"] = probe
            if not probe.get("ok"):
                add("PRS-009", "critical",
                    "probe fsync fallito nella directory dati", probe.get("error"))
            elif probe.get("latency_ms", 0) > 250:
                add("PRS-009", "warning",
                    "fsync lento (>250ms): latenza di scrittura degradata",
                    f"latency_ms={probe.get('latency_ms')}")

        # --- Marker di problemi di recovery nel log ---
        markers = _log_recovery_markers(inst)
        for m in markers:
            add("PRS-008", "critical",
                "marker di errore di recovery/caricamento nel log", m)

        out["status"] = max((a["level"] for a in alerts), key=_RANK.get,
                            default="ok")
        return out


def overview(limit=100):
    """Valutazione compatta per tutte le istanze (dashboard)."""
    from .storage import get_store
    out = []
    for name in sorted(get_store().data.get("instances", {})):
        try:
            h = check(name)
            out.append({"instance": name, "active": h["active"],
                        "status": h["status"],
                        "alerts": h["alerts"][:limit]})
        except Exception as e:
            out.append({"instance": name, "active": None, "status": "unknown",
                        "alerts": [{"code": "PRS-000", "level": "warning",
                                    "message": "valutazione fallita",
                                    "detail": str(e)}]})
    return out
