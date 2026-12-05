"""Gestione multi-istanza: creazione, ciclo di vita, isolamento, risorse.

Ogni istanza è isolata con:
- utente di sistema dedicato (rds-<nome>);
- directory dati / log / socket dedicate;
- unit systemd dedicata (pveredis-<nome>.service) con limiti di risorse;
- porta e file di configurazione propri.
"""
import grp
import hashlib
import os
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import time

from . import caps as capslib
from . import lock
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


def is_private_ip(ip):
    """True per indirizzi IPv4 privati (RFC1918). Mai IP pubblici/0.0.0.0."""
    try:
        parts = [int(p) for p in str(ip).split(".")]
        if len(parts) != 4:
            return False
        a, b = parts[0], parts[1]
        return (a == 10 or (a == 172 and 16 <= b <= 31) or
                (a == 192 and b == 168))
    except (ValueError, AttributeError):
        return False


def local_interface_ip(ip):
    """Verifica che l'IP sia assegnato a un'interfaccia locale (non loopback).

    Senza il comando 'ip' (ambienti di test) la verifica è solo di formato."""
    if shutil.which("ip") is None:
        return True
    try:
        r = subprocess.run(["ip", "-4", "-o", "addr", "show"],
                           capture_output=True, text=True, timeout=5)
    except Exception:
        return True
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        if parts[1] == "lo":
            continue
        cidr = parts[3]
        if cidr.split("/")[0] == str(ip):
            return True
    return False


def validate_guest_bind(ip):
    """guest_bind: IP privato, assegnato a un'interfaccia locale.

    Vengono rifiutati 0.0.0.0, IP pubblici e IP non presenti sul nodo
    (Redis non esposto su Internet, mai)."""
    if ip in (None, ""):
        return None
    ip = str(ip).strip()
    if ip in ("0.0.0.0", "::", "*"):
        _err("guest_bind: 0.0.0.0 non ammesso (esporrebbe Redis su tutte le interfacce)")
    if not is_private_ip(ip):
        _err(f"guest_bind: '{ip}' non è un indirizzo privato (RFC1918); "
             f"l'esposizione pubblica è vietata")
    if not local_interface_ip(ip):
        _err(f"guest_bind: '{ip}' non è assegnato a un'interfaccia locale del nodo")
    return ip


def guest_endpoint(inst):
    """Endpoint TCP per i workload guest: guest_bind oppure bind."""
    return (inst.get("guest_bind") or inst.get("bind"), int(inst["port"]))


def _acl_hash(password):
    """Hash SHA-256 esadecimale per il file users.acl (Redis 8: prefisso '#')."""
    return hashlib.sha256(password.encode()).hexdigest()


def _default_acl_line(inst):
    """Riga del file users.acl per l'utente default.

    P0: mai 'nopass' per impostazione predefinita. L'utente default è
    l'identità amministrativa dell'istanza e DEVE essere protetto dalla
    password (coerente con requirepass)."""
    h = inst.get("default_password_hash")
    if not h:
        raise RuntimeError(
            f"istanza '{inst.get('name')}': hash password default assente; "
            f"eseguire la migrazione di autenticazione (prm instance auth-migrate)")
    return f"user default on #{h} ~* &* +@all"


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


def _tmpfiles_path():
    return "/etc/tmpfiles.d/pve-redis.conf"


def sync_tmpfiles(instances=None):
    """Rigenera /etc/tmpfiles.d/pve-redis.conf e crea subito le directory /run.

    /run è un tmpfs: al riavvio del nodo le directory
    /run/pve-redis/<istanza> vengono cancellate. Le unit pveredis-* hanno
    ReadWritePaths su quelle directory: se non esistono, systemd fallisce il
    setup del namespace (226/NAMESPACE) e le istanze non partono. Questa voce
    garantisce la ricreazione a ogni avvio (systemd-tmpfiles-setup.service è
    ordinato prima di basic.target, quindi prima di tutte le unit istanza).
    """
    if instances is None:
        st = get_store()
        instances = st.data.get("instances", {})
    if paths.TMPFILES_SKIP:
        # ambiente di test isolato: non toccare /etc/tmpfiles.d reale
        return
    lines = [
        "# Gestito da pve-redis-manager (prm). NON editare a mano.",
        "# Ricrea /run/pve-redis/<istanza> dopo il wipe di /run al riavvio.",
        "d /run/pve-redis 0755 root root -",
    ]
    for name, inst in sorted(instances.items()):
        run_dir = inst.get("run_dir") or os.path.join(paths.SYS_RUN_DIR, name)
        user = inst.get("system_user") or paths.INSTANCE_USER_PREFIX + name
        lines.append(f"d {run_dir} 0750 {user} {user} -")
    path = _tmpfiles_path()
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)
    os.chmod(path, 0o644)
    # applica subito (crea solo le directory mancanti; non tocca le esistenti)
    subprocess.run(["systemd-tmpfiles", "--create", path],
                   capture_output=True, check=False)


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
    """spec: name, binary?, version?, port?, bind?, dirs?, resources?, description?

    P0 sicurezza: ogni nuova istanza nasce con autenticazione obbligatoria:
    - requirepass generato casualmente (scritto in redis.conf);
    - utente default con password hashata nel file ACL (MAI nopass);
    - permessi ristretti (0640 root:<utente istanza>) per conf e ACL.
    """
    with lock.locked_store() as st:
        return _create_locked(st, spec, start=start, enable=enable,
                              apply_profile=apply_profile)


def _create_locked(st, spec, start=True, enable=True, apply_profile=None):
    apply_profile = apply_profile or spec.get("apply_profile")
    name = spec["name"].strip().lower()
    if not NAME_RE.match(name):
        _err("nome non valido: usare [a-z0-9-], 2-31 caratteri, inizio lettera")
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

    # validazione bind/guest_bind PRIMA di creare utenti/directory/unit:
    # una specifica non valida non deve lasciare residui sul sistema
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
    # accesso guest su rete privata: IP privato locale, mai 0.0.0.0/pubblico
    guest_bind = validate_guest_bind(spec.get("guest_bind"))
    bind_line = bind if not guest_bind else f"{bind} {guest_bind}"

    # password amministrativa generata per QUESTA istanza (identità indipendente)
    admin_pw = secrets.token_hex(16)

    # utente di sistema dedicato
    if not _user_exists(user):
        subprocess.run(["useradd", "--system", "--no-create-home",
                        "--home-dir", data_dir, "--shell", "/usr/sbin/nologin",
                        "--comment", f"PVE Redis instance {name}", user], check=True)

    for d in (data_dir, log_dir, run_dir, conf_dir):
        os.makedirs(d, exist_ok=True, mode=0o750)
        try:
            shutil.chown(d, user=user, group=user)
        except LookupError:
            pass  # utente assente solo in ambiente di test isolato

    conf_text = BASE_CONF_TEMPLATE.format(
        name=name, bind=bind_line, port=port, conf_dir=conf_dir,
        run_dir=run_dir, log_dir=log_dir, data_dir=data_dir)
    # autenticazione obbligatoria: requirepass coerente con il default ACL
    conf_text += f"requirepass {admin_pw}\n"
    if apply_profile:
        from .profiles import apply_profile_to_text
        conf_text, _ = apply_profile_to_text(conf_text, apply_profile,
                                             mode="overwrite")
        if not re.search(r'^requirepass\s+\S+', conf_text, re.M):
            conf_text += f"requirepass {admin_pw}\n"
    with open(conf_path, "w") as f:
        f.write(conf_text)
    with open(acl_path, "w") as f:
        f.write(f"user default on #{_acl_hash(admin_pw)} ~* &* +@all\n")
    # permessi ristretti: contengono credenziali (requirepass / hash ACL)
    try:
        shutil.chown(conf_path, user="root", group=user)
        shutil.chown(acl_path, user="root", group=user)
    except LookupError:
        # l'utente di sistema può mancare solo in ambiente di test isolato
        pass
    os.chmod(conf_path, 0o640)
    os.chmod(acl_path, 0o640)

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
        "guest_bind": guest_bind,
        "data_dir": data_dir,
        "log_dir": log_dir,
        "run_dir": run_dir,
        "conf_dir": conf_dir,
        "conf_path": conf_path,
        "acl_path": acl_path,
        "system_user": user,
        "enabled": enable,
        "profile": apply_profile or None,
        "default_password_hash": _acl_hash(admin_pw),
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
    st.log_event("info", f"istanza '{name}' creata (porta {port}, Redis {version}, "
                         f"autenticazione obbligatoria)")
    # persistenza /run dopo i riavvii del nodo (systemd-tmpfiles)
    sync_tmpfiles(st.data["instances"])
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
    """Applica un patch all'istanza (porta, bind, binary, risorse, ...).

    A08: il re-invio dello stesso valore di porta NON è un errore; il cambio
    di binario ricalcola la versione Redis.
    """
    with lock.locked_store() as st:
        inst = st.data["instances"].get(name)
        if not inst:
            _err(f"istanza '{name}' non trovata")
        protected = {"name", "conf_path", "acl_path", "data_dir", "log_dir",
                     "run_dir", "conf_dir", "system_user", "created_at",
                     "default_password_hash"}
        requires_rewrite = False
        bind_changed = False
        binary_changed = False
        for k, v in patch.items():
            if k in protected or v is None:
                continue
            if k == "guest_bind":
                # vuoto/None rimuove l'accesso guest; valida IP privato locale
                new_gb = validate_guest_bind(v)
                if new_gb != inst.get("guest_bind"):
                    inst["guest_bind"] = new_gb
                    bind_changed = True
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
                if v != int(inst.get("port") or 0):
                    # A08: stesso valore -> nessun controllo (non è un errore)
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
                # A08: la versione deve riflettere il binario effettivo
                try:
                    out = subprocess.run([str(v), "--version"],
                                         capture_output=True, text=True,
                                         timeout=10)
                    inst["version"] = capslib.parse_version(
                        out.stdout + out.stderr)
                except Exception:
                    pass
                binary_changed = True
            elif k in ("version",):
                inst[k] = str(v)
            else:
                inst[k] = v
        st.save()
        # B02: la modifica di bind/port/guest_bind deve raggiungere redis.conf,
        # quella di binary l'unit systemd — coerenza tra store, file e servizio.
        if bind_changed:
            conf = RedisConf.load(inst["conf_path"])
            bind_line = inst["bind"] or "127.0.0.1"
            if inst.get("guest_bind"):
                bind_line = f"{bind_line} {inst['guest_bind']}"
            conf.set("bind", bind_line)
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
    """Clona un'istanza in modo transazionale con identità indipendente.

    A03: la nuova istanza NON eredita credenziali: password default nuova
    (generata da create_instance), utenti ACL clonati con password nuove,
    aclfile riscritto sul percorso proprio. In caso di errore in una
    qualsiasi fase, la creazione viene annullata (rollback pulito)."""
    from . import acl as aclmod
    if not new_name or not NAME_RE.match(str(new_name).strip().lower()):
        _err("nome clone non valido: usare [a-z0-9-], 2-31 caratteri")
    new_name = str(new_name).strip().lower()
    with lock.locked_store() as st:
        src = st.data["instances"].get(name)
        if not src:
            _err(f"istanza '{name}' non trovata")
        if new_name == name:
            _err("il clone deve avere un nome diverso dall'originale")
        if new_name in st.data["instances"]:
            _err(f"istanza '{new_name}' già esistente")
        spec = {
            "name": new_name, "binary": src["binary"], "version": src["version"],
            "port": None, "bind": src["bind"],
            "resources": src.get("resources", {}),
            "description": f"clone di {name}",
        }
        inst = None
        try:
            # 1. creazione della nuova identità (password default NUOVA)
            inst = _create_locked(st, spec, start=False, enable=False)
            # 2. configurazione copiata con identità riscritte
            src_conf = RedisConf.load(src["conf_path"])
            # credenziali MAI ereditate: requirepass rigenerato per il clone
            clone_pw = secrets.token_hex(16)
            src_conf.set("requirepass", clone_pw)
            src_conf.set("aclfile", inst["acl_path"])   # A03: mai l'ACL sorgente
            src_conf.set("port", inst["port"])
            src_conf.set("pidfile", f"{inst['run_dir']}/{new_name}.pid")
            src_conf.set("logfile", f"{inst['log_dir']}/{new_name}.log")
            src_conf.set("dir", inst["data_dir"])
            if src_conf.get("unixsocket"):
                src_conf.set("unixsocket", os.path.join(inst["run_dir"], "redis.sock"))
            src_conf.save(inst["conf_path"])
            inst["default_password_hash"] = _acl_hash(clone_pw)
            # 3. ACL: utenti clonati con password RIGENERATE (mai riusare)
            cloned_users = []
            for u in list(src.get("acl_users", [])):
                nu = dict(u)
                nu["password"] = aclmod.acl_hash(secrets.token_hex(16))
                nu.pop("nopass", None)
                cloned_users.append(nu)
            inst["acl_users"] = cloned_users
            aclmod.write_acl_file(new_name)
            # 4. profilo e descrizione ereditati
            if src.get("profile"):
                inst["profile"] = src["profile"]
            # 5. dati (facoltativo)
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
            st.save()
            # 6. stato del servizio come la sorgente
            if src.get("enabled"):
                control(new_name, "enable")
            if status(name).get("active") == "active":
                control(new_name, "start")
            st.log_event("info", f"istanza '{new_name}' creata come clone di "
                                 f"'{name}' (ACL e credenziali indipendenti)")
            return inst
        except Exception as e:
            # rollback pulito: l'istanza parziale viene rimossa
            try:
                if new_name in st.data["instances"]:
                    _delete_locked(st, new_name, keep_data=False)
            except Exception:
                pass
            raise RuntimeError(f"clonazione fallita e annullata: {e}")


def delete_instance(name, keep_data=False):
    with lock.locked_store() as st:
        if name not in st.data["instances"]:
            _err(f"istanza '{name}' non trovata")
        return _delete_locked(st, name, keep_data=keep_data)


def _delete_locked(st, name, keep_data=False):
    inst = st.data["instances"][name]
    try:
        control(name, "stop")
    except Exception:
        pass
    # timer di backup automatici dell'istanza (import lazy: evita ciclo)
    try:
        from . import backup as _backup
        inst["backup_policy"] = {**(inst.get("backup_policy") or {}),
                                 "enabled": False}
        st.save()
        _backup.sync_backup_timer(name)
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
        # protezione: si rimuovono SOLO le directory canoniche dell'istanza
        # (mai percorsi personalizzati che potrebbero appartenere ad altro)
        for key, root in (("data_dir", paths.SYS_DATA_DIR),
                          ("log_dir", paths.SYS_LOG_DIR),
                          ("run_dir", paths.SYS_RUN_DIR),
                          ("conf_dir", paths.SYS_CONF_DIR)):
            p = inst.get(key)
            expected = os.path.join(root, name)
            if p and p == expected:
                shutil.rmtree(p, ignore_errors=True)
            elif p:
                st.log_event("warning", f"istanza '{name}': directory {key} "
                                        f"personalizzata ({p}) NON rimossa")
    # F-012: la cronologia (var/history/<istanza>) è rimossa insieme
    # all'istanza: nessuna history orfana di istanze eliminate
    hist = os.path.join(paths.HISTORY_DIR, name)
    if os.path.isdir(hist):
        shutil.rmtree(hist, ignore_errors=True)
    # F-012: anche le serie metriche dell'istanza eliminata vengono rimosse
    # (l'overview è già filtrato, ma il DB non deve accumulare dati orfani)
    try:
        from . import metrics as _metrics
        _metrics.cleanup_instance(name)
    except Exception:
        pass
    del st.data["instances"][name]
    st.save()
    st.log_event("warning", f"istanza '{name}' rimossa (keep_data={keep_data})")
    # aggiorna le voci tmpfiles: nessuna directory /run orfana al riavvio
    sync_tmpfiles(st.data["instances"])
    return True


def control(name, action):
    with lock.locked_store() as st:
        if name not in st.data["instances"]:
            _err(f"istanza '{name}' non trovata")
        inst = st.data["instances"][name]
        cmds = {"start": ["start"], "stop": ["stop"], "restart": ["restart"],
                "enable": ["enable"], "disable": ["disable"]}
        if action not in cmds:
            _err(f"azione '{action}' non valida")
        r = subprocess.run(["systemctl"] + cmds[action] + [_unit_name(name)],
                           capture_output=True, text=True)
        if action in ("enable", "disable"):
            inst["enabled"] = action == "enable"
            st.save()
        if r.returncode != 0:
            _err(f"systemctl {action} fallito: {r.stderr.strip() or r.stdout.strip()}")
        st.log_event("info", f"istanza '{name}': {action}")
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


def _unit_memory_limit(name):
    """MemoryMax dell'unit systemd dell'istanza (byte) o None."""
    try:
        r = subprocess.run(
            ["systemctl", "show", "-p", "MemoryMax", "--value",
             _unit_name(name)],
            capture_output=True, text=True, timeout=5)
        v = r.stdout.strip()
        if v and v.isdigit():
            return int(v)
    except Exception:
        pass
    return None


def memory_consistency(maxmemory, unit_limit):
    """F-004: verifica di coerenza tra maxmemory Redis e MemoryMax systemd.

    Redis oltre il limite cgroup viene OOM-killed; serve inoltre margine per
    fork (RDB/AOF) e overhead (~50%)."""
    if not maxmemory or maxmemory <= 0:
        return {"ok": True, "state": "unlimited", "message": None}
    if not unit_limit:
        return {"ok": False, "state": "unknown",
                "message": "MemoryMax dell'unit non rilevabile"}
    if maxmemory > unit_limit:
        return {"ok": False, "state": "danger",
                "message": ("maxmemory Redis supera MemoryMax dell'unit: "
                            "rischio OOM-kill del processo")}
    if maxmemory * 1.5 > unit_limit:
        return {"ok": False, "state": "warning",
                "message": ("margine ridotto: MemoryMax dovrebbe essere "
                            "almeno ~1.5x maxmemory (fork/overhead)")}
    return {"ok": True, "state": "ok", "message": None}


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

    # F-004: limite dell'unit systemd e verifica di coerenza memoria
    unit_mem = _unit_memory_limit(name)
    # NB: nome locale distinto dalla funzione omonima (evita lo shadowing
    # e l'UnboundLocalError nel corpo di live_info)
    mem_check = memory_consistency(int(num("maxmemory")), unit_mem)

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
        "unit_memory_max": unit_mem,
        "memory_consistency": mem_check,
        "total_connections_received": info.get("total_connections_received"),
        "rejected_connections": info.get("rejected_connections"),
        "total_error_replies": info.get("total_error_replies"),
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


def connections(name):
    """Connessioni correnti dell'istanza per utente ACL + contatori globali.

    Solo lettura: CLIENT LIST (campo user), INFO stats per rifiuti ed errori.
    """
    inst = get_instance(name)
    pw = _instance_password(inst)
    env = dict(os.environ)
    if pw:
        env["REDISCLI_AUTH"] = pw  # S04
    out = {"instance": name, "by_user": {}, "total": 0,
           "rejected_connections": None, "total_error_replies": None}
    r = subprocess.run(["redis-cli", "-p", str(inst["port"]),
                        "CLIENT", "LIST", "TYPE", "normal"],
                       env=env, capture_output=True, text=True, timeout=10)
    if r.returncode == 0:
        for line in r.stdout.splitlines():
            if not line.strip():
                continue
            user = "default"
            m = re.search(r"\buser=(\S+)", line)
            if m:
                user = m.group(1)
            out["by_user"][user] = out["by_user"].get(user, 0) + 1
            out["total"] += 1
    info = live_info(name) or {}
    out["rejected_connections"] = info.get("rejected_connections")
    out["total_error_replies"] = info.get("total_error_replies")
    return out


def latency_histogram(name):
    """Percentili di latenza dell'istanza (LATENCY HISTOGRAM, p50..p99.9).

    Solo lettura: nessun LATENCY RESET (non altera lo stato dell'istanza).

    Redis 8 risponde con una mappa per comando {calls, histogram_usec[]} dove
    histogram_usec è una sequenza PIATTA di coppie (usec, cumulato). I
    percentili aggregati vengono calcolati localmente; se il client emette
    righe 'p50 = ...' già pronte, vengono usate direttamente."""
    inst = get_instance(name)
    pw = _instance_password(inst)
    cmd = ["redis-cli", "-p", str(inst["port"]), "LATENCY", "HISTOGRAM"]
    env = dict(os.environ)
    if pw:
        env["REDISCLI_AUTH"] = pw  # S04
    r = subprocess.run(cmd, env=env, capture_output=True, text=True,
                       timeout=15)
    if r.returncode != 0:
        _err(f"LATENCY HISTOGRAM fallito: {r.stderr.strip()}")
    lines = [ln.strip() for ln in r.stdout.splitlines()]
    unit = "microseconds"
    percentiles = {}
    for line in lines:
        if line.lower().startswith("unit"):
            unit = line.split(":", 1)[1].strip()
        m = re.match(r'^p(\d+(?:\.\d+)?)\s*=\s*([0-9.]+(?:e[+-]?\d+)?)',
                     line, re.I)
        if m:
            q = m.group(1)
            base = q.rstrip("0").rstrip(".")
            percentiles["p" + q] = float(m.group(2))
            percentiles["p" + base] = float(m.group(2))
    if not percentiles:
        percentiles = _parse_latency_histogram_lines(lines)
    calls = None
    try:
        info = live_info(name) or {}
        calls = int(info.get("total_commands_processed") or 0)
    except (TypeError, ValueError):
        calls = None
    if calls is not None:
        percentiles.setdefault("calls", calls)
    return {"instance": name, "unit": unit, "percentiles": percentiles,
            "total_commands_processed": calls}


def _parse_latency_histogram_lines(lines):
    """Aggrega le coppie (usec, cumulato) per comando in percentili globali."""
    groups = {}
    i = 0
    n = len(lines)
    while i < n:
        tok = lines[i]
        if tok in ("calls", "histogram_usec") or not tok:
            i += 1
            continue
        if i + 3 <= n and lines[i + 1] == "calls":
            try:
                calls = int(lines[i + 2])
            except ValueError:
                i += 1
                continue
            j = i + 3
            pairs = []
            if j < n and lines[j] == "histogram_usec":
                j += 1
                vals = []
                while j < n and re.fullmatch(r'\d+', lines[j] or ""):
                    vals.append(int(lines[j]))
                    j += 1
                # coppie piatte (usec, cumulato)
                for k in range(0, len(vals) - 1, 2):
                    pairs.append((vals[k], vals[k + 1]))
            groups[tok] = {"calls": calls, "pairs": pairs}
            i = j
        else:
            i += 1
    if not groups:
        return {}
    total_calls = sum(g["calls"] for g in groups.values())
    if total_calls <= 0:
        return {}
    # per ogni uso di bucket: cumulato complessivo = somma dei cumulati per
    # comando all'ultima coppia con usec <= bucket
    events = []
    for g in groups.values():
        prev = 0
        for usec, cum in sorted(g["pairs"]):
            events.append((usec, g["calls"], cum - prev))  # contributo delta
            prev = cum
    events.sort(key=lambda e: e[0])
    out = {}
    targets = {"p50": 0.50, "p75": 0.75, "p90": 0.90, "p95": 0.95,
               "p99": 0.99, "p999": 0.999}
    cum = 0
    for usec, _, delta in events:
        cum += delta
        for pname, frac in list(targets.items()):
            if pname not in out and cum >= frac * total_calls:
                out[pname] = usec
    return out


def _instance_password(inst):
    conf = RedisConf.load(inst["conf_path"])
    return conf.get("requirepass")


def ensure_instance_auth(name, new_password=None):
    """P0 migrazione: garantisce autenticazione obbligatoria su un'istanza.

    Se l'istanza è già protetta (requirepass presente, default ACL senza
    nopass, hash coerente) non cambia nulla. Altrimenti:
    - genera (o usa, se fornito) un nuovo requirepass;
    - riscrive users.acl con 'user default on #<hash>' (mai nopass);
    - applica a caldo nell'ordine sicuro: CONFIG SET requirepass, poi
      ACL LOAD (con la nuova password);
    - verifica: PING autenticato = PONG, PING senza auth = NOAUTH.
    """
    with lock.locked_store() as st:
        inst = st.data["instances"].get(name)
        if not inst:
            _err(f"istanza '{name}' non trovata")
        conf = RedisConf.load(inst["conf_path"])
        cur_pw = conf.get("requirepass") or None
        acl_text = ""
        if os.path.isfile(inst["acl_path"]):
            with open(inst["acl_path"]) as f:
                acl_text = f.read()
        default_nopass = bool(re.search(
            r'^user\s+default\s+.*\bnopass\b', acl_text, re.M))
        expected_hash = inst.get("default_password_hash")
        secured = bool(cur_pw) and not default_nopass and bool(expected_hash)
        if secured and not new_password:
            return {"status": "already_secured", "instance": name}

        new_pw = new_password or cur_pw or secrets.token_hex(16)
        new_hash = _acl_hash(new_pw)
        inst["default_password_hash"] = new_hash
        st.save()

        active = status(name).get("active") == "active"

        def _cli(pw, *args):
            cmd = ["redis-cli", "-p", str(inst["port"])] + list(args)
            env = dict(os.environ)
            if pw:
                env["REDISCLI_AUTH"] = pw
            return subprocess.run(cmd, env=env, capture_output=True,
                                  text=True, timeout=10)

        if active:
            # 1. CONFIG SET requirepass con la password correntemente attiva
            #    (o senza auth se l'istanza era nopass)
            r = _cli(cur_pw, "CONFIG", "SET", "requirepass", new_pw)
            if r.returncode != 0 or "OK" not in (r.stdout or ""):
                raise RuntimeError(f"CONFIG SET requirepass fallito: "
                                   f"{r.stderr.strip() or r.stdout.strip()}")
            # 2. riscrive il file ACL (default con hash nuovo) e lo applica
            from . import acl as aclmod
            aclmod.write_acl_file(name)
            r = _cli(new_pw, "ACL", "LOAD")
            if r.returncode != 0:
                raise RuntimeError(f"ACL LOAD fallito: "
                                   f"{r.stderr.strip() or r.stdout.strip()}")

        # 3. configurazione su disco coerente
        conf.set("requirepass", new_pw)
        conf.save(inst["conf_path"])
        os.chmod(inst["conf_path"], 0o640)
        try:
            shutil.chown(inst["conf_path"], user="root", group=inst["system_user"])
        except OSError:
            pass

        # 4. verifica su Redis: autenticata = PONG, non autenticata = NOAUTH
        verification = {}
        if active:
            ok = _cli(new_pw, "PING")
            verification["auth_ping"] = ok.stdout.strip()
            bad = _cli(None, "PING")
            verification["noauth_ping"] = bad.stdout.strip()
            verification["noauth_rc"] = bad.returncode
        st.log_event("warning", f"istanza '{name}': autenticazione "
                                f"obbligatoria applicata (default non nopass, "
                                f"verifica={verification})")
        return {"status": "secured", "instance": name,
                "verification": verification}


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


def find_orphans():
    """F-003: processi redis-server in esecuzione con utente rds-* che NON
    corrispondono ad alcuna istanza nello store (unità rimossa senza stop,
    store perso, ecc.). Sola lettura."""
    st = get_store()
    known_users = {i.get("system_user")
                   for i in st.data["instances"].values()}
    orphans = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = entry
        cmdline = ""
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmdline = f.read().replace(b"\0", b" ").decode("utf-8",
                                                                "replace")
        except OSError:
            continue
        if "redis-server" not in cmdline:
            continue
        try:
            uid = os.stat(f"/proc/{pid}").st_uid
            user = pwd.getpwuid(uid).pw_name
        except (OSError, KeyError):
            continue
        if not user.startswith(paths.INSTANCE_USER_PREFIX):
            continue
        if user in known_users:
            continue
        cwd = ""
        try:
            cwd = os.readlink(f"/proc/{pid}/cwd")
        except OSError:
            pass
        orphans.append({"pid": int(pid), "user": user, "cmdline": cmdline,
                        "cwd": cwd})
    return orphans


def cleanup_orphan(pid, confirm=False, remove_user=True):
    """F-003: termina un processo orfano verificato e rimuove l'eventuale
    utente rds-* dedicato. Richiede conferma esplicita; MAI usato su utenti
    o processi appartenenti a istanze registrate nello store."""
    if not confirm:
        raise RuntimeError("conferma esplicita richiesta (confirm=true)")
    orphans = {o["pid"]: o for o in find_orphans()}
    target = orphans.get(int(pid))
    if not target:
        raise RuntimeError(f"nessun orfano verificato con pid {pid}")
    st = get_store()
    known_users = {i.get("system_user")
                   for i in st.data["instances"].values()}
    if target["user"] in known_users:
        raise RuntimeError(f"l'utente {target['user']} appartiene a "
                           f"un'istanza registrata: operazione rifiutata")
    subprocess.run(["kill", "-TERM", str(pid)], check=False)
    deadline = time.time() + 10
    while time.time() < deadline:
        if not os.path.isdir(f"/proc/{pid}"):
            break
        time.sleep(0.3)
    else:
        subprocess.run(["kill", "-KILL", str(pid)], check=False)
    if remove_user and _user_exists(target["user"]):
        subprocess.run(["userdel", target["user"]], capture_output=True)
    get_store().log_event("warning", f"orfano rimosso: pid {pid} "
                                     f"(utente {target['user']})")
    return {"removed": True, **target}
