"""Gestione multi-istanza: creazione, ciclo di vita, isolamento, risorse.

Ogni istanza è isolata con:
- utente di sistema dedicato (rds-<nome>);
- directory dati / log / socket dedicate;
- unit systemd dedicata (pveredis-<nome>.service) con limiti di risorse;
- porta e file di configurazione propri.
"""
import grp
import os
import pwd
import re
import shutil
import socket
import subprocess
import time

from . import caps as capslib
from . import paths
from .redisconf import RedisConf
from .storage import get_store

NAME_RE = re.compile(r'^[a-z][a-z0-9-]{1,30}$')

BASE_CONF_TEMPLATE = """\
# ============================================================
# Configurazione generata da pve-redis-manager
# Istanza: {name}
# NON modificare a mano: usa la GUI o l'API del manager.
# Le direttive personalizzate aggiunte in coda vengono preservate.
# ============================================================
bind {bind}
port {port}
protected-mode yes
daemonize no
supervised systemd
pidfile {run_dir}/{name}.pid
logfile {log_dir}/{name}.log
dir {data_dir}
aclfile {conf_dir}/users.acl
save 3600 1 300 100 60 10000
rdbcompression yes
dbfilename dump.rdb
appendonly no
appendfsync everysec
maxmemory-policy noeviction
maxclients 10000
slowlog-log-slower-than 10000
slowlog-max-len 128
latency-monitor-threshold 0
notify-keyspace-events ""
loglevel notice
databases 16
always-show-logo no
io-threads 4
"""

UNIT_TEMPLATE = """\
[Unit]
Description=PVE Redis instance {name} (managed by pve-redis-manager)
Documentation=man:redis-server(1)
After=network.target

[Service]
Type=notify
User={user}
Group={user}
ExecStart={binary} {conf_path}
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths={data_dir} {log_dir} {run_dir}
{memory_max}{cpu_quota}{io_weight}[Install]
WantedBy=multi-user.target
"""


def _err(msg):
    raise RuntimeError(msg)


def list_instances():
    st = get_store()
    return dict(sorted(st.data["instances"].items()))


def get_instance(name):
    st = get_store()
    if name not in st.data["instances"]:
        _err(f"istanza '{name}' non trovata")
    return st.data["instances"][name]


def _unit_name(name):
    return f"{paths.UNIT_PREFIX}{name}.service"


# --- CPU in tempo reale del processo redis (come lo status PVE) ---
_cpu_cache = {}


def _main_pid(name):
    try:
        r = subprocess.run(
            ["systemctl", "show", "-p", "MainPID", "--value",
             _unit_name(name)],
            capture_output=True, text=True, timeout=5)
        return int(r.stdout.strip())
    except Exception:
        return None


def _proc_ticks(pid):
    """utime+stime (in centesimi di secondo) da /proc/<pid>/stat."""
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            fields = f.read().split()
        # il comm può contenere spazi/parentesi: si trova il token che
        # termina con ')' e da lì si contano i campi: utime/stime sono i
        # campi 14/15 (1-based) → indici 13/14 (0-based)
        idx = None
        for i, tok in enumerate(fields):
            if tok.endswith(")"):
                idx = i
                break
        if idx is None:
            return None
        return int(fields[idx + 12]) + int(fields[idx + 13])
    except Exception:
        return None


def proc_cpu_pct(name):
    """Percentuale CPU del processo redis tra due letture consecutive."""
    pid = _main_pid(name)
    if pid is None:
        return None
    ticks = _proc_ticks(pid)
    if ticks is None:
        return None
    now = time.monotonic()
    prev = _cpu_cache.get(name)
    _cpu_cache[name] = (now, ticks)
    if not prev:
        return None
    dticks = ticks - prev[1]
    dwall = now - prev[0]
    if dwall <= 0:
        return None
    # HZ=100 → 1 tick = 0.01 s di CPU
    return round(min(100.0, dticks / 100.0 / dwall * 100.0), 2)


def free_port(prefer=None):
    if prefer:
        try:
            with socket.socket() as s:
                s.bind(("127.0.0.1", prefer))
                return prefer
        except OSError:
            pass
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def next_free_port(base=paths.DEFAULT_REDIS_PORT_BASE):
    used = {int(i["port"]) for i in list_instances().values() if str(i.get("port", "")).isdigit()}
    p = base
    while p < base + 500:
        if p not in used and _port_free(p):
            return p
        p += 1
    return free_port()


def _port_free(p):
    try:
        with socket.socket() as s:
            s.bind(("127.0.0.1", p))
            return True
    except OSError:
        return False


def create_instance(spec, start=True, enable=True, apply_profile=None):
    """spec: name, binary?, version?, port?, bind?, dirs?, resources?, description?"""
    apply_profile = apply_profile or spec.get("apply_profile")
    name = spec["name"].strip().lower()
    if not NAME_RE.match(name):
        _err("nome non valido: usare [a-z0-9-], 2-31 caratteri, inizio lettera")
    st = get_store()
    if name in st.data["instances"]:
        _err(f"istanza '{name}' già esistente")
    if spec.get("user") and spec["user"] in ("root",):
        _err("l'utente di sistema non può essere root")

    binary = spec.get("binary") or shutil.which("redis-server")
    if not binary or not os.access(binary, os.X_OK):
        _err(f"binario redis-server non trovato: {binary}")
    version = spec.get("version") or capslib.parse_version(
        subprocess.run([binary, "--version"], capture_output=True, text=True).stdout)

    port = spec.get("port")
    if not port:
        port = next_free_port()
    port = int(port)
    if port < 1 or port > 65535:
        _err("porta fuori intervallo")
    if not _port_free(port):
        _err(f"porta {port} già in uso")
    for other, i in st.data["instances"].items():
        if i.get("port") == port:
            _err(f"porta {port} già assegnata all'istanza '{other}'")

    user = paths.INSTANCE_USER_PREFIX + name
    data_dir = spec.get("data_dir") or os.path.join(paths.SYS_DATA_DIR, name)
    log_dir = spec.get("log_dir") or os.path.join(paths.SYS_LOG_DIR, name)
    run_dir = os.path.join(paths.SYS_RUN_DIR, name)
    conf_dir = os.path.join(paths.SYS_CONF_DIR, name)
    conf_path = os.path.join(conf_dir, "redis.conf")
    acl_path = os.path.join(conf_dir, "users.acl")

    # utente di sistema dedicato
    if not _user_exists(user):
        subprocess.run(["useradd", "--system", "--no-create-home",
                        "--home-dir", data_dir, "--shell", "/usr/sbin/nologin",
                        "--comment", f"PVE Redis instance {name}", user], check=True)

    for d in (data_dir, log_dir, run_dir, conf_dir):
        os.makedirs(d, exist_ok=True, mode=0o750)
        shutil.chown(d, user=user, group=user)

    bind = str(spec.get("bind", paths.DEFAULT_REDIS_BIND))
    if "\n" in bind or "\r" in bind:
        _err("bind non valido")
    try:
        socket.inet_pton(socket.AF_INET, bind)
    except OSError:
        try:
            socket.inet_pton(socket.AF_INET6, bind)
        except OSError:
            _err("bind deve essere un indirizzo IP")
    conf_text = BASE_CONF_TEMPLATE.format(
        name=name, bind=bind, port=port, conf_dir=conf_dir,
        run_dir=run_dir, log_dir=log_dir, data_dir=data_dir)
    if apply_profile:
        from .profiles import apply_profile_to_text
        conf_text, _ = apply_profile_to_text(conf_text, apply_profile,
                                             mode="overwrite")
    with open(conf_path, "w") as f:
        f.write(conf_text)
    with open(acl_path, "w") as f:
        f.write("user default on nopass ~* &* +@all\n")

    resources = spec.get("resources") or {}
    if not isinstance(resources, dict):
        _err("risorse non valide")
    if "memory_max" in resources:
        mem = str(resources["memory_max"])
        if not re.fullmatch(r'[1-9][0-9]*(?:[KMGTP]|[KMG]i)?B?', mem):
            _err("memory_max non valido")
    if "cpu_quota" in resources:
        cpu = int(resources["cpu_quota"])
        if cpu < 1 or cpu > 6400:
            _err("cpu_quota fuori intervallo")
    if "io_weight" in resources:
        io = int(resources["io_weight"])
        if io < 1 or io > 10000:
            _err("io_weight fuori intervallo")
    unit_path = os.path.join(paths.SYS_UNIT_DIR, _unit_name(name))
    _write_unit(name, unit_path, binary, conf_path, user, data_dir, log_dir,
                run_dir, resources)
    subprocess.run(["systemctl", "daemon-reload"], check=True)

    inst = {
        "name": name,
        "binary": binary,
        "version": version,
        "port": port,
        "bind": bind,
        "data_dir": data_dir,
        "log_dir": log_dir,
        "run_dir": run_dir,
        "conf_dir": conf_dir,
        "conf_path": conf_path,
        "acl_path": acl_path,
        "system_user": user,
        "enabled": enable,
        "profile": apply_profile or None,
        "resources": {
            "memory_max": resources.get("memory_max", "1G"),
            "cpu_quota": resources.get("cpu_quota", 200),   # % (200 = 2 core)
            "io_weight": resources.get("io_weight", 100),
        },
        "description": spec.get("description", ""),
        "created_at": _now(),
    }
    st.data["instances"][name] = inst
    st.save()
    st.log_event("info", f"istanza '{name}' creata (porta {port}, Redis {version})")
    if enable:
        control(name, "enable")
    if start:
        control(name, "start")
        _wait_ready(inst)
    return inst


def _write_unit(name, unit_path, binary, conf_path, user, data_dir, log_dir,
                run_dir, resources):
    mem = resources.get("memory_max")
    cpu = resources.get("cpu_quota")
    io = resources.get("io_weight")
    unit = UNIT_TEMPLATE.format(
        name=name, user=user, binary=binary, conf_path=conf_path,
        data_dir=data_dir, log_dir=log_dir, run_dir=run_dir,
        memory_max=f"MemoryMax={mem}\n" if mem else "",
        cpu_quota=f"CPUQuota={cpu}%\n" if cpu else "",
        io_weight=f"IOWeight={io}\n" if io else "")
    with open(unit_path, "w") as f:
        f.write(unit)


def update_instance(name, patch):
    inst = get_instance(name)
    st = get_store()
    protected = {"name", "conf_path", "acl_path", "data_dir", "log_dir",
                 "run_dir", "conf_dir", "system_user", "created_at"}
    requires_rewrite = False
    bind_changed = False
    binary_changed = False
    for k, v in patch.items():
        if k in protected or v is None:
            continue
        if k == "resources":
            if not isinstance(v, dict):
                _err("risorse non valide")
            cur_resources = inst.setdefault("resources", {})
            if "memory_max" in v:
                mem = str(v["memory_max"])
                if not re.fullmatch(r'[1-9][0-9]*(?:[KMGTP]|[KMG]i)?B?', mem):
                    _err("memory_max non valido")
            if "cpu_quota" in v:
                cpu = int(v["cpu_quota"])
                if cpu < 1 or cpu > 6400:
                    _err("cpu_quota fuori intervallo")
            if "io_weight" in v:
                io = int(v["io_weight"])
                if io < 1 or io > 10000:
                    _err("io_weight fuori intervallo")
            cur_resources.update(v)
            requires_rewrite = True
        elif k == "port":
            v = int(v)
            if v < 1 or v > 65535:
                _err("porta fuori intervallo")
            for other, other_inst in st.data["instances"].items():
                if other != name and int(other_inst.get("port", 0)) == v:
                    _err(f"porta {v} già assegnata all'istanza '{other}'")
            if not _port_free(v):
                _err(f"porta {v} in uso")
            inst[k] = v
            bind_changed = True
            requires_rewrite = True
        elif k == "bind":
            bind = str(v)
            if "\n" in bind or "\r" in bind:
                _err("bind non valido")
            try:
                socket.inet_pton(socket.AF_INET, bind)
            except OSError:
                try:
                    socket.inet_pton(socket.AF_INET6, bind)
                except OSError:
                    _err("bind deve essere un indirizzo IP")
            inst[k] = bind
            bind_changed = True
        elif k == "binary":
            if not os.access(str(v), os.X_OK):
                _err(f"binario non eseguibile: {v}")
            inst[k] = str(v)
            binary_changed = True
        elif k in ("version",):
            inst[k] = str(v)
        else:
            inst[k] = v
    st.save()
    # B02: la modifica di bind/port deve raggiungere redis.conf, quella di
    # binary l'unit systemd — coerenza tra store, file e servizio.
    if bind_changed:
        conf = RedisConf.load(inst["conf_path"])
        conf.set("bind", inst["bind"])
        if "port" in patch:
            conf.set("port", str(inst["port"]))
        conf.save(inst["conf_path"])
    if requires_rewrite or binary_changed:
        _write_unit(name, os.path.join(paths.SYS_UNIT_DIR, _unit_name(name)),
                    inst["binary"], inst["conf_path"], inst["system_user"],
                    inst["data_dir"], inst["log_dir"], inst["run_dir"],
                    inst["resources"])
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        st.log_event("info", f"istanza '{name}': risorse/unit aggiornate")
    if bind_changed or binary_changed:
        st.log_event("warning", f"istanza '{name}': bind/binary aggiornati "
                                f"(configurazione persistente); per applicare "
                                f"al servizio attivo usare Riavvia")
    return inst


def clone_instance(name, new_name, copy_data=False):
    src = get_instance(name)
    spec = {
        "name": new_name, "binary": src["binary"], "version": src["version"],
        "port": None, "bind": src["bind"],
        "resources": src.get("resources", {}),
        "description": f"clone di {name}",
    }
    if src["conf_path"] and os.path.isfile(src["conf_path"]):
        pass  # la config viene ricreata dal template; meglio copiare?
    inst = create_instance(spec, start=False, enable=False)
    # copia la configurazione (senza parametri identità che vengono riscritti)
    src_conf = RedisConf.load(src["conf_path"])
    src_conf.set("port", inst["port"])
    src_conf.set("pidfile", f"{inst['run_dir']}/{new_name}.pid")
    src_conf.set("logfile", f"{inst['log_dir']}/{new_name}.log")
    src_conf.set("dir", inst["data_dir"])
    if src_conf.get("unixsocket"):
        src_conf.set("unixsocket", os.path.join(inst["run_dir"], "redis.sock"))
    src_conf.save(inst["conf_path"])
    # eredita il profilo della sorgente
    if src.get("profile"):
        inst["profile"] = src["profile"]
        st = get_store()
        st.save()
    if copy_data:
        for fn in ("dump.rdb", "appendonlydir"):
            s = os.path.join(src["data_dir"], fn)
            if os.path.exists(s):
                d = os.path.join(inst["data_dir"], fn)
                if os.path.isdir(s):
                    shutil.copytree(s, d, symlinks=True)
                else:
                    shutil.copy2(s, d)
        _chown_tree(inst["data_dir"], inst["system_user"])
    if src.get("enabled"):
        control(new_name, "enable")
    if status(name).get("active") == "active":
        control(new_name, "start")
    return inst


def delete_instance(name, keep_data=False):
    inst = get_instance(name)
    st = get_store()
    try:
        control(name, "stop")
    except Exception:
        pass
    try:
        subprocess.run(["systemctl", "disable", _unit_name(name)],
                       capture_output=True)
    except Exception:
        pass
    unit_path = os.path.join(paths.SYS_UNIT_DIR, _unit_name(name))
    if os.path.exists(unit_path):
        os.unlink(unit_path)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    if _user_exists(inst["system_user"]):
        subprocess.run(["userdel", inst["system_user"]], capture_output=True)
    if not keep_data:
        shutil.rmtree(inst["data_dir"], ignore_errors=True)
        shutil.rmtree(inst["log_dir"], ignore_errors=True)
        shutil.rmtree(inst["conf_dir"], ignore_errors=True)
    del st.data["instances"][name]
    st.save()
    st.log_event("warning", f"istanza '{name}' rimossa (keep_data={keep_data})")
    return True


def control(name, action):
    inst = get_instance(name)
    cmds = {"start": ["start"], "stop": ["stop"], "restart": ["restart"],
            "enable": ["enable"], "disable": ["disable"]}
    if action not in cmds:
        _err(f"azione '{action}' non valida")
    r = subprocess.run(["systemctl"] + cmds[action] + [_unit_name(name)],
                       capture_output=True, text=True)
    if action in ("enable", "disable"):
        st = get_store()
        inst["enabled"] = action == "enable"
        st.save()
    if r.returncode != 0:
        _err(f"systemctl {action} fallito: {r.stderr.strip() or r.stdout.strip()}")
    get_store().log_event("info", f"istanza '{name}': {action}")
    if action == "start":
        _wait_ready(inst)
    return status(name)


def _wait_ready(inst, timeout=15):
    import time
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = status(inst["name"])
        if s.get("active") == "active":
            try:
                info = live_info(inst["name"])
                if info and info.get("uptime") is not None:
                    return
            except Exception:
                pass
        time.sleep(0.5)


def status(name):
    inst = get_instance(name)
    r = subprocess.run(["systemctl", "is-active", _unit_name(name)],
                       capture_output=True, text=True)
    active = r.stdout.strip()
    info = None
    if active == "active":
        try:
            info = live_info(name)
        except Exception:
            info = None
    return {"name": name, "active": active, "enabled": inst.get("enabled", False),
            "unit": _unit_name(name), "info": info}


def live_info(name):
    inst = get_instance(name)
    pw = _instance_password(inst)
    cmd = ["redis-cli", "-p", str(inst["port"])]
    env = dict(os.environ)
    if pw:
        env["REDISCLI_AUTH"] = pw  # S04: mai password negli argv
    cmd += ["INFO", "ALL"]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True,
                       timeout=10)
    if r.returncode != 0:
        return None
    info = {}
    for line in r.stdout.splitlines():
        if ":" in line and not line.startswith("#"):
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()

    def num(field, default=0):
        try:
            return float(info.get(field, default) or default)
        except ValueError:
            return default

    # latenza media per comando (usec totali / chiamate totali) da commandstats
    total_calls, total_usec = 0.0, 0.0
    for k, v in info.items():
        if k.startswith("cmdstat_"):
            try:
                calls = float(v.split("calls=")[1].split(",")[0])
                usec = float(v.split("usec=")[1].split(",")[0])
                total_calls += calls
                total_usec += usec
            except (ValueError, IndexError):
                pass
    # latenza media per comando (usec totali / chiamate totali) da
    # commandstats; si tengono 2 decimali perché alimentano la percentuale
    # del widget Ritardo IO
    avg_latency_us = round(total_usec / total_calls, 2) if total_calls else None

    # CPU in tempo reale del processo (tra due letture di /proc/<pid>/stat)
    cpu = proc_cpu_pct(name)

    # occupazione disco della directory dati dell'istanza
    disk = None
    try:
        data_dir = inst.get("data_dir") or ""
        if data_dir and os.path.isdir(data_dir):
            u = shutil.disk_usage(data_dir)
            disk = {"total": u.total, "used": u.used, "free": u.free}
    except OSError:
        disk = None

    out = {
        "redis_version": info.get("redis_version"),
        "uptime_seconds": info.get("uptime_in_seconds"),
        "connected_clients": info.get("connected_clients"),
        "blocked_clients": info.get("blocked_clients"),
        "used_memory_human": info.get("used_memory_human"),
        "used_memory_peak_human": info.get("used_memory_peak_human"),
        "maxmemory_human": info.get("maxmemory_human"),
        "used_memory": int(num("used_memory")),
        "used_memory_peak": int(num("used_memory_peak")),
        "maxmemory": int(num("maxmemory")),
        "total_connections_received": info.get("total_connections_received"),
        "total_commands_processed": info.get("total_commands_processed"),
        "keyspace_hits": info.get("keyspace_hits"),
        "keyspace_misses": info.get("keyspace_misses"),
        "expired_keys": info.get("expired_keys"),
        "evicted_keys": info.get("evicted_keys"),
        "instantaneous_ops_per_sec": info.get("instantaneous_ops_per_sec"),
        "avg_latency_us": avg_latency_us,
        "role": info.get("role"),
        "connected_slaves": info.get("connected_slaves"),
        "aof_enabled": info.get("aof_enabled"),
        "rdb_last_save_time": info.get("rdb_last_save_time"),
        "disk": disk,
        "cpu": cpu,
    }
    return out


def live_config(name):
    """CONFIG GET * sull'istanza attiva (configurazione effettiva)."""
    inst = get_instance(name)
    pw = _instance_password(inst)
    cmd = ["redis-cli", "-p", str(inst["port"])]
    env = dict(os.environ)
    if pw:
        env["REDISCLI_AUTH"] = pw  # S04
    cmd += ["CONFIG", "GET", "*"]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True,
                       timeout=10)
    if r.returncode != 0:
        _err(f"CONFIG GET fallito: {r.stderr.strip()}")
    lines = r.stdout.splitlines()
    out = {}
    for i in range(0, len(lines) - 1, 2):
        out[lines[i]] = lines[i + 1]
    return out


def _instance_password(inst):
    conf = RedisConf.load(inst["conf_path"])
    return conf.get("requirepass")


def journal(name, lines=200):
    r = subprocess.run(["journalctl", "-u", _unit_name(name), "-n", str(lines),
                        "--no-pager", "-o", "cat"], capture_output=True, text=True)
    return r.stdout


def _user_exists(user):
    try:
        pwd.getpwnam(user)
        return True
    except KeyError:
        return False


def _chown_tree(path, user):
    try:
        subprocess.run(["chown", "-R", f"{user}:{user}", path], check=True)
    except Exception:
        pass


def _now():
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def verify_port_conflicts():
    """Controllo collisioni porte tra istanze."""
    conflicts = []
    for name, i in list_instances().items():
        for other, j in list_instances().items():
            if name < other and i["port"] == j["port"]:
                conflicts.append({"a": name, "b": other, "port": i["port"]})
    return conflicts
