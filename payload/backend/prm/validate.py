"""Validazione configurazioni Redis: sintassi, capacità, valori, boot test, OS.

La pipeline produce errori (bloccanti) e warning (segnalazioni non distruttive).
Le direttive non catalogate NON sono un errore: vengono preservate e segnalate.
"""
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time

from . import caps as capslib
from .redisconf import RedisConf, ConfParseError
from .directives import ENUMS, migrate_hint, RESTART_RECOMMENDED

BYTES_RE = re.compile(r'^(\d+)\s*(b|k|kb|m|mb|g|gb|t|tb)$', re.I)
DUR_RE = re.compile(r'^(\d+)\s*(ms|s)$', re.I)
INT_RE = re.compile(r'^-?\d+$')


def validate_conf(text, version=None, boot_test=False, binary=None):
    """Valida una configurazione completa. Ritorna dict {ok, errors, warnings, notes}."""
    errors, warnings, notes = [], [], []

    # 1. sintassi
    try:
        conf = RedisConf(text=text)
    except ConfParseError as e:
        errors.append({"type": "syntax", "message": str(e)})
        return {"ok": False, "errors": errors, "warnings": warnings,
                "notes": notes, "conf": None}

    # 2. capacità per versione
    caps = None
    if version:
        caps = capslib.capabilities_for(version)
        if not caps:
            warnings.append({"type": "caps", "message":
                             f"report di capacità non disponibile per Redis {version}; "
                             f"eseguire 'prm caps refresh' o avviare la calibrazione dalla GUI"})

    known_names = set(caps["directives"].keys()) if caps else set()

    for name in conf.names():
        if name in ("include",):
            continue
        if caps and name not in known_names:
            hint = migrate_hint(name)
            if hint and hint.get("kind") == "renamed":
                warnings.append({"type": "deprecated", "directive": name,
                                 "message": f"'{name}' rinominata in '{hint['to']}' "
                                            f"(da Redis {hint['since']})"})
            elif hint and hint.get("kind") == "removed":
                warnings.append({"type": "removed", "directive": name,
                                 "message": f"'{name}' rimossa in Redis {hint['since']}: "
                                            f"{hint.get('note', '')}"})
            elif hint and hint.get("kind") == "deprecated":
                warnings.append({"type": "deprecated", "directive": name,
                                 "message": f"'{name}' deprecata: {hint.get('note', '')}"})
            else:
                notes.append({"type": "custom", "directive": name,
                              "message": f"'{name}' non è catalogata per questa versione; "
                                         f"verrà preservata così com'è"})

    # 3. valori per direttive catalogate
    if caps:
        for name in conf.names():
            if name not in known_names:
                continue
            meta = caps["directives"][name]
            for value in conf.get_all(name):
                v_err = _validate_value(name, value, meta)
                if v_err:
                    errors.append({"type": "value", "directive": name,
                                   "value": value, "message": v_err})

    # 4. note di sistema (OS level)
    os_notes = _os_checks(conf, caps)
    notes.extend(os_notes)

    # 5. boot test opzionale
    boot = None
    if boot_test and not errors:
        boot = boot_test_conf(text, binary=binary)
        if boot.get("error"):
            errors.append({"type": "boot", "message": boot["error"],
                           "log": boot.get("log", "")[-600:]})
        elif boot.get("warnings"):
            for w in boot["warnings"]:
                warnings.append({"type": "boot", "message": w})

    return {"ok": not errors, "errors": errors, "warnings": warnings,
            "notes": notes, "conf": conf, "boot_test": boot,
            "caps": {"version": version, "directives": len(known_names)} if caps else None}


def _validate_value(name, value, meta):
    t = meta.get("type")
    if t == "bool":
        if value.lower() not in ("yes", "no"):
            return f"valore booleano atteso (yes/no), ricevuto '{value}'"
    elif t == "int":
        if not INT_RE.match(value):
            return f"valore intero atteso, ricevuto '{value}'"
    elif t == "bytes":
        if not BYTES_RE.match(value):
            return f"dimensione attesa (es. 128mb), ricevuta '{value}'"
    elif t == "duration":
        if not (DUR_RE.match(value) or INT_RE.match(value)):
            return f"durata attesa (es. 100ms, 5s o intero), ricevuta '{value}'"
    elif t == "enum":
        enum = meta.get("enum")
        if enum and value.lower() not in enum:
            return f"valore non ammesso '{value}': attesi {', '.join(enum)}"
    if name in ("databases",):
        try:
            if not 1 <= int(value) <= 16:
                return "databases deve essere tra 1 e 16"
        except ValueError:
            pass
    if name == "maxmemory-policy" and value == "noeviction":
        pass  # ammesso, nessun errore
    if name == "requirepass":
        # P0: l'autenticazione amministrativa è obbligatoria
        if not value or value.strip() in ('', '""', "''"):
            return "requirepass non può essere vuoto (autenticazione obbligatoria)"
    if name == "notify-keyspace-events":
        if not re.match(r'^[KEg$lshzxeA]*$', value):
            return f"flag eventi non validi: '{value}' (attesi K E g $ l s h z x e A)"
    if name == "save":
        v = value.strip()
        if v in ("", '""'):
            return None  # snapshot disabilitati: valido
        parts = v.split()
        if len(parts) % 2:
            return "save richiede coppie 'secondi modifiche'"
        for s, c in zip(parts[0::2], parts[1::2]):
            if not (INT_RE.match(s) and INT_RE.match(c)):
                return f"coppia save non valida: '{s} {c}'"
    if name == "port":
        try:
            if not 0 <= int(value) <= 65535:
                return "port deve essere tra 0 e 65535"
        except ValueError:
            return "port deve essere un intero"
    return None


def _os_checks(conf, caps):
    notes = []
    overcommit = "/proc/sys/vm/overcommit_memory"
    if os.path.exists(overcommit):
        v = open(overcommit).read().strip()
        if v != "1":
            notes.append({"type": "os", "directive": "vm.overcommit_memory",
                          "message": f"vm.overcommit_memory={v}: Redis raccomanda 1 "
                                     f"(sysctl vm.overcommit_memory=1)"})
    thp = "/sys/kernel/mm/transparent_hugepage/enabled"
    if os.path.exists(thp):
        v = open(thp).read().strip()
        if "never" not in v:
            notes.append({"type": "os", "directive": "transparent_hugepage",
                          "message": f"THP attivo ({v}): Redis raccomanda 'never'"})
    somaxconn = "/proc/sys/net/core/somaxconn"
    if os.path.exists(somaxconn):
        v = open(somaxconn).read().strip()
        backlog = 511
        if conf and conf.get("tcp-backlog"):
            try:
                backlog = int(conf.get("tcp-backlog"))
            except ValueError:
                pass
        if int(v) < backlog:
            notes.append({"type": "os", "directive": "net.core.somaxconn",
                          "message": f"somaxconn={v} < tcp-backlog={backlog}"})
    # memoria: confronto maxmemory con memoria totale del nodo
    if conf and conf.get("maxmemory") and conf.get("maxmemory") not in ("0",):
        m = BYTES_RE.match(conf.get("maxmemory"))
        if m:
            val = int(m.group(1)) * {"b": 1, "k": 1024, "kb": 1024, "m": 1024**2,
                                     "mb": 1024**2, "g": 1024**3, "gb": 1024**3,
                                     "t": 1024**4, "tb": 1024**4}[m.group(2).lower()]
            total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
            if val > total:
                notes.append({"type": "hardware", "directive": "maxmemory",
                              "message": f"maxmemory ({conf.get('maxmemory')}) supera la "
                                         f"RAM del nodo ({total // 1024**3} GB)"})
    return notes


def _drop_privs():
    """F-006: preexec_fn che fa girare il processo figlio come 'nobody'.

    Se il processo padre è root (manager), il demone di test/calibrazione
    NON deve ereditare i privilegi: il figlio passa a nobody:nogroup prima
    dell'exec. Se già non-root, nessun cambiamento."""
    import pwd as _pwd
    if os.getuid() != 0:
        return
    try:
        nb = _pwd.getpwnam("nobody")
        os.setgid(nb.pw_gid)
        os.setuid(nb.pw_uid)
    except (KeyError, OSError):
        pass


def _stop_test_daemon(workdir, port, env):
    """Arresto SICURO del solo demone di test: prima shutdown via redis-cli,
    poi SIGTERM/SIGKILL sull'ESATTO pid registrato nel pidfile del workdir.
    Mai pkill generico: nessun rischio di colpire processi altrui."""
    try:
        subprocess.run(["redis-cli", "-p", str(port), "shutdown", "nosave"],
                       env=env, capture_output=True, timeout=5)
    except Exception:
        pass
    try:
        pidfile = os.path.join(workdir, "t.pid")
        if os.path.isfile(pidfile):
            tpid = int(open(pidfile).read().strip())
            if tpid > 1:
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        os.kill(tpid, sig)
                    except OSError:
                        break
                    time.sleep(0.3)
    except (OSError, ValueError):
        pass


def _safe_binary(binary):
    """F-006: accetta SOLO binari redis-server assoluti, esistenti ed
    eseguibili, che si dichiarano Redis server (--version).

    Nota: su Debian 13 /usr/bin/redis-server è un symlink multicall verso
    redis-check-rdb (il dispatch avviene per argv[0]): la verifica NON può
    basarsi sul basename del realpath, ma sull'output di --version.
    Ritorna il realpath o None."""
    if not binary or not os.path.isabs(binary):
        return None
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        return None
    try:
        r = subprocess.run([binary, "--version"], capture_output=True,
                           text=True, timeout=10)
        if r.returncode == 0 and "Redis server" in (r.stdout + r.stderr):
            return os.path.realpath(binary)
    except Exception:
        pass
    return None


def boot_test_conf(text, binary=None, timeout=25):
    """Boot test: avvia redis-server con la configurazione su porta temporanea
    e verifica che raggiunga 'Ready to accept connections', poi arresta.

    F-006 hardening:
    - directory temporanea dedicata (mkdtemp) con permessi 0700 e ownership
      dell'utente NON privilegiato che esegue il test;
    - il processo redis NON gira come root: subprocess con user/group
      'nobody' (nessun demone di test con privilegi);
    - percorso binario verificato (esistente ed eseguibile), mai
      interpolazione shell, argv separati;
    - porta libera effimera, dir/pidfile/logfile sovrascritti in modo da
      confinare TUTTE le scritture nella directory temporanea;
    - timeout rigido e cleanup che rimuove SOLO la directory temporanea."""
    binary = binary or shutil.which("redis-server")
    # F-006: solo binari redis-server assoluti e verificati. Si mantiene il
    # percorso ORIGINALE per l'esecuzione: il multicall Debian si comporta
    # da server solo se argv[0] termina con 'redis-server' (il symlink).
    if not _safe_binary(binary):
        return {"error": "binario redis-server non valido o non trovato"}
    # utente non privilegiato per il processo di test (F-006: mai root)
    import pwd as _pwd
    run_user, run_group = "nobody", None
    try:
        run_group = _pwd.getpwnam(run_user).pw_gid
    except Exception:
        run_user, run_group = None, None

    workdir = tempfile.mkdtemp(prefix="prm-boottest-")
    os.chmod(workdir, 0o700)
    if run_user:
        try:
            shutil.chown(workdir, user=run_user, group=run_group)
        except (OSError, LookupError):
            pass
    port = capslib.free_port()
    conf_path = os.path.join(workdir, "test.conf")
    with open(conf_path, "w") as f:
        f.write(text)
    os.chmod(conf_path, 0o600)
    if run_user:
        try:
            shutil.chown(conf_path, user=run_user, group=run_group)
        except (OSError, LookupError):
            pass
    try:
        password = None
        m = re.search(r'^requirepass\s+(\S+)', text, re.M)
        if m:
            password = m.group(1).strip('"\'')
        cmd = [binary, conf_path, "--port", str(port),
               "--pidfile", f"{workdir}/t.pid", "--logfile", f"{workdir}/t.log",
               "--daemonize", "yes", "--dir", workdir,
               "--protected-mode", "yes"]
        kwargs = {"capture_output": True, "text": True, "timeout": timeout}
        if run_user:
            kwargs["user"] = run_user
            kwargs["group"] = run_group
        p = subprocess.run(cmd, **kwargs)
        if p.returncode != 0:
            log = _read(f"{workdir}/t.log")
            return {"error": "avvio fallito", "log": log or (p.stdout + p.stderr)}
        deadline = time.time() + timeout
        warnings = []
        env = dict(os.environ)
        if password:
            env["REDISCLI_AUTH"] = password  # S04
        while time.time() < deadline:
            r = subprocess.run(["redis-cli", "-p", str(port), "ping"],
                               env=env, capture_output=True, text=True,
                               timeout=5)
            if r.stdout.strip() == "PONG":
                log = _read(f"{workdir}/t.log")
                # warning dal log di avvio
                for line in (log or "").splitlines():
                    if line.startswith("# WARNING") or "# Warning" in line:
                        warnings.append(line.split("Warning", 1)[-1].strip().lstrip(":").strip())
                subprocess.run(["redis-cli", "-p", str(port), "shutdown",
                                "nosave"], env=env, capture_output=True,
                               timeout=5)
                return {"ok": True, "log": log, "warnings": warnings[:8]}
            time.sleep(0.3)
        log = _read(f"{workdir}/t.log")
        _stop_test_daemon(workdir, port, env)
        return {"error": "timeout: istanza non pronta", "log": log}
    finally:
        time.sleep(0.3)
        # cleanup SICURO: rimuove solo la directory temporanea creata qui
        if workdir and os.path.isdir(workdir) and \
                workdir.startswith(tempfile.gettempdir()):
            shutil.rmtree(workdir, ignore_errors=True)


def _read(path):
    try:
        return open(path, errors="replace").read()
    except OSError:
        return ""


def classify_impact(changes, caps):
    """Classifica l'impatto di un insieme di modifiche (nome -> (vecchio, nuovo))."""
    hot, restart, os_level, hardware = [], [], [], []
    os_names = {"vm.overcommit_memory", "transparent_hugepage", "net.core.somaxconn",
                "vm.swappiness"}
    for name, (old, new) in changes.items():
        if name in os_names:
            os_level.append({"name": name, "old": old, "new": new})
            continue
        meta = caps.get("directives", {}).get(name, {}) if caps else {}
        needs = not meta.get("hot", False) or name in RESTART_RECOMMENDED
        if needs:
            restart.append({"name": name, "old": old, "new": new})
        else:
            hot.append({"name": name, "old": old, "new": new})
    if any(c["name"] == "maxmemory" for c in hot + restart):
        hardware.append({"name": "maxmemory",
                         "message": "verificare che la RAM del nodo sia sufficiente"})
    return {
        "hot": hot, "restart": restart, "os_level": os_level, "hardware": hardware,
        "requires_restart": bool(restart),
        "requires_os": bool(os_level),
        "requires_hardware": bool(hardware),
    }
