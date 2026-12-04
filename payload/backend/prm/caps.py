"""Rilevamento dinamico delle capacità della versione Redis installata.

Non ci si affida a un elenco statico: per ogni binario redis-server trovato si
genera un "report di capacità" che include tutte le direttive conosciute da
CONFIG GET *, i valori di default e lo stato di modificabilità a caldo
(rilevato empiricamente con CONFIG SET dello stesso valore).
"""
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time

from . import paths
from .directives import infer_type

VERSION_RE = re.compile(r'v=(\d+\.\d+\.\d+)')


def parse_version(raw):
    m = VERSION_RE.search(raw or "")
    if m:
        return m.group(1)
    m = re.search(r'(\d+\.\d+(?:\.\d+)?)', raw or "")
    return m.group(1) if m else "unknown"


def find_binaries():
    """Scopre tutti i binari redis-server nel sistema (apt, custom, altre versioni)."""
    found = {}
    candidates = set()
    for exe in ("redis-server",):
        p = shutil.which(exe)
        if p:
            candidates.add(p)
    # binari con suffisso versione (es. redis-server-7.2, /opt/redis/7.4/bin/redis-server)
    for d in os.environ.get("PATH", "").split(":") + [
            "/usr/local/bin", "/opt/redis/bin", "/usr/local/redis/bin"]:
        if not d or not os.path.isdir(d):
            continue
        try:
            for f in os.listdir(d):
                if re.match(r'^redis-server[\d.-]*$', f):
                    candidates.add(os.path.join(d, f))
        except OSError:
            continue
    # directory versionate /opt/redis/<ver>/bin/redis-server
    for base in ("/opt/redis", "/usr/local/redis"):
        if os.path.isdir(base):
            for ver in os.listdir(base):
                p = os.path.join(base, ver, "bin", "redis-server")
                if os.path.isfile(p) and os.access(p, os.X_OK):
                    candidates.add(p)
    for p in sorted(candidates):
        real = os.path.realpath(p)
        if real in {os.path.realpath(existing) for existing in found.keys()}:
            continue
        try:
            out = subprocess.run([p, "--version"], capture_output=True,
                                 text=True, timeout=10)
            ver = parse_version(out.stdout + out.stderr)
            found[p] = {"binary": p, "version": ver, "raw": out.stdout.strip() or out.stderr.strip()}
        except Exception:
            continue
    return found


def free_port(prefer=0):
    s = socket.socket()
    s.bind(("127.0.0.1", prefer or 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _cli(port, *args, password=None, timeout=10):
    cmd = ["redis-cli", "-p", str(port)]
    cmd += list(args)
    env = dict(os.environ)
    if password:
        env["REDISCLI_AUTH"] = password
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)


def calibrate(binary):
    """Genera il report di capacità per un binario redis-server.

    Avvia un'istanza temporanea su una porta libera, interroga CONFIG GET *,
    verifica per ogni direttiva se è modificabile a caldo, poi arresta tutto.
    """
    ver_raw = subprocess.run([binary, "--version"], capture_output=True,
                             text=True, timeout=10)
    version = parse_version(ver_raw.stdout + ver_raw.stderr)
    workdir = tempfile.mkdtemp(prefix="prm-calib-")
    port = free_port()
    conf = os.path.join(workdir, "calib.conf")
    with open(conf, "w") as f:
        f.write(f"port {port}\nbind 127.0.0.1\nprotected-mode yes\n"
                f"daemonize yes\npidfile {workdir}/calib.pid\n"
                f"logfile {workdir}/calib.log\ndir {workdir}\n"
                f"save \"\"\nappendonly no\n")
    # F-006: anche la calibrazione (operazione admin) gira non-root quando
    # il manager è root: processi temporanei mai con privilegi elevati.
    # preexec_fn esegue setgid/setuid(nobody) NEL FIGLIO prima dell'exec;
    # il workdir viene ceduto a nobody per permettere pidfile/logfile.
    from . import validate as _v
    preexec = _v._drop_privs
    try:
        import pwd as _pwd
        nb = _pwd.getpwnam("nobody")
        os.chown(workdir, nb.pw_uid, nb.pw_gid)
    except (KeyError, OSError):
        preexec = None
    try:
        boot = subprocess.run([binary, conf], capture_output=True, text=True,
                              timeout=20, preexec_fn=preexec)
        if boot.returncode != 0:
            raise RuntimeError(f"avvio calibrazione fallito: {boot.stdout} {boot.stderr}")
        deadline = time.time() + 15
        ok = False
        while time.time() < deadline:
            p = _cli(port, "ping")
            if p.stdout.strip() == "PONG":
                ok = True
                break
            time.sleep(0.25)
        if not ok:
            raise RuntimeError(f"istanza di calibrazione non raggiungibile: "
                               + open(f"{workdir}/calib.log").read()[-500:])

        raw = _cli(port, "CONFIG", "GET", "*", timeout=30).stdout
        lines = raw.splitlines()
        defaults = {}
        for i in range(0, len(lines) - 1, 2):
            defaults[lines[i]] = lines[i + 1]

        directives = {}
        for name, default in defaults.items():
            hot, err = _probe_hot(port, name, default)
            directives[name] = {
                "default": default,
                "type": infer_type(name, default),
                "hot": hot,
                "probe_error": err,
            }
        report = {
            "redis_version": version,
            # F-015: percorso reale normalizzato (mai path simbolici/stantii)
            "binary": os.path.realpath(binary),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "source": "CONFIG GET * + probe CONFIG SET",
            "directives": directives,
        }
        save_report(report)
        return report
    finally:
        try:
            _cli(port, "shutdown", "nosave")
        except Exception:
            pass
        time.sleep(0.3)
        shutil.rmtree(workdir, ignore_errors=True)


def _probe_hot(port, name, default):
    """CONFIG SET dello stesso valore: se OK la direttiva è modificabile a caldo."""
    try:
        p = _cli(port, "CONFIG", "SET", name, default, timeout=10)
        out = (p.stdout + p.stderr).strip()
        if p.returncode == 0:
            return True, None
        if "immutable" in out:
            return False, "immutable"
        return False, out[:160]
    except Exception as e:
        return False, str(e)[:160]


def report_path(version):
    return os.path.join(paths.CAPS_DIR, f"redis-{version}.json")


def save_report(report):
    paths.ensure_dirs()
    with open(report_path(report["redis_version"]), "w") as f:
        json.dump(report, f, indent=2, sort_keys=True)


def load_report(version):
    p = report_path(version)
    if not os.path.isfile(p):
        return None
    with open(p) as f:
        return json.load(f)


def list_reports():
    out = []
    if os.path.isdir(paths.CAPS_DIR):
        for f in sorted(os.listdir(paths.CAPS_DIR)):
            if f.startswith("redis-") and f.endswith(".json"):
                try:
                    rep = json.load(open(os.path.join(paths.CAPS_DIR, f)))
                    out.append({"version": rep["redis_version"],
                                "binary": rep["binary"],
                                "generated_at": rep.get("generated_at"),
                                "directives": len(rep["directives"])})
                except Exception:
                    continue
    return out


def capabilities_for(version):
    """Report capacità + integrazione catalogo statico per una versione."""
    rep = load_report(version)
    if not rep:
        return None
    from . import directives as D
    enriched = {}
    for name, info in rep["directives"].items():
        hint = D.migrate_hint(name)
        enriched[name] = dict(info)
        enriched[name]["section"] = D.section_for(name)
        enriched[name]["description"] = D.description_for(name)
        enriched[name]["enum"] = D.enum_for(name)
        enriched[name]["migration"] = hint
        enriched[name]["restart_recommended"] = (
            not info["hot"] or name in D.RESTART_RECOMMENDED)
    return {
        "redis_version": rep["redis_version"],
        "binary": rep["binary"],
        "generated_at": rep.get("generated_at"),
        "directives": enriched,
        "migrations": D.MIGRATIONS,
    }
