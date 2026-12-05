"""Backup e restore dedicati per le istanze Redis (P0 persistenza).

Un backup è sempre consistente e verificabile:
- RDB: BGSAVE, attesa del completamento, copia di dump.rdb, verifica con
  redis-check-rdb;
- AOF (dove applicabile): BGREWRITEAOF, attesa del completamento, copia di
  appendonlydir + manifest, verifica con redis-check-aof (fix su copia);
- configurazione e ACL copiati sempre;
- metadati: versione Redis, identificativo istanza, timestamp, dimensione,
  checksum SHA-256 di ogni file, esito delle verifiche.

Il restore è controllato: verifica integrità, compatibilità versioni,
preview, conferma esplicita, ripristino con rollback su errore. Non può mai
sovrascrivere un'altra istanza: target diverso = nuova istanza dedicata.
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid

from . import instances
from . import lock
from . import paths
from .storage import get_store

BACKUP_ROOT = paths.BACKUP_DIR


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _seq():
    return time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# LAST_BACKUP — puntatore all'ultimo backup valido
#
# BUG CORRETTO (fix 1.2.0): var/LAST_BACKUP puntava a directory di rollback
# del deploy (var/backup-*), non a un backup istanza. Ora è scritto SOLO dal
# modulo backup con un percorso relativo verificabile:
#   backups/<istanza>/<id>
# lettura e scrittura convalidano sempre l'esistenza della directory, così
# un puntatore orfano viene riconosciuto e scartato (mai restituito).
# ---------------------------------------------------------------------------
def write_last_backup(inst_name, bid):
    """Registra l'ultimo backup valido (percorso relativo verificato)."""
    bd = _instance_backup_dir(inst_name, bid)
    if not os.path.isdir(bd):
        raise RuntimeError(f"backup '{bid}' di '{inst_name}' non presente "
                           f"su disco: LAST_BACKUP non aggiornato")
    rel = os.path.relpath(bd, paths.VAR)
    tmp = paths.LAST_BACKUP_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write(rel + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, paths.LAST_BACKUP_FILE)
    os.chmod(paths.LAST_BACKUP_FILE, 0o600)
    return rel


def read_last_backup():
    """Legge il puntatore e lo convalida: mai percorsi non validi."""
    try:
        with open(paths.LAST_BACKUP_FILE) as f:
            rel = f.read().strip()
    except OSError:
        return None
    if not rel:
        return None
    # solo percorsi relativi dentro var/backups (mai rollback deploy o /abs)
    norm = os.path.normpath(rel)
    if norm.startswith("..") or os.path.isabs(norm) or "/" not in norm:
        return None
    parts = norm.split(os.sep)
    if len(parts) < 2 or parts[0] != "backups":
        return None
    if not os.path.isdir(os.path.join(paths.VAR, norm)):
        return None
    return {"instance": parts[1], "id": parts[2] if len(parts) > 2 else None,
            "path": norm}


def clear_last_backup_if(inst_name, bid):
    """Se il puntatore indica il backup rimosso, lo azzera (mai orfani)."""
    cur = read_last_backup()
    if cur and cur["instance"] == inst_name and cur["id"] == bid:
        try:
            os.unlink(paths.LAST_BACKUP_FILE)
        except OSError:
            pass


def _cli(inst, *args, timeout=15):
    cmd = ["redis-cli", "-p", str(inst["port"])] + list(args)
    env = dict(os.environ)
    pw = instances._instance_password(inst)
    if pw:
        env["REDISCLI_AUTH"] = pw
    return subprocess.run(cmd, env=env, capture_output=True, text=True,
                          timeout=timeout)


def _info_field(inst, section, field, timeout=15):
    r = _cli(inst, "INFO", section, timeout=timeout)
    if r.returncode != 0:
        return None
    for line in r.stdout.splitlines():
        if line.startswith(field + ":"):
            return line.split(":", 1)[1].strip()
    return None


def _wait_bgsave(inst, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = _info_field(inst, "persistence", "rdb_bgsave_in_progress")
        if v == "0":
            return True
        time.sleep(0.5)
    return False


def _wait_aof_rewrite(inst, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = _info_field(inst, "persistence", "aof_rewrite_in_progress")
        if v == "0":
            return True
        time.sleep(0.5)
    return False


def _instance_backup_dir(inst_name, bid):
    return os.path.join(BACKUP_ROOT, inst_name, bid)


def list_backups(inst_name=None):
    out = []
    if not os.path.isdir(BACKUP_ROOT):
        return out
    for name in sorted(os.listdir(BACKUP_ROOT)):
        if inst_name and name != inst_name:
            continue
        d = os.path.join(BACKUP_ROOT, name)
        if not os.path.isdir(d):
            continue
        for bid in sorted(os.listdir(d)):
            bd = os.path.join(d, bid)
            if not os.path.isdir(bd):
                continue
            meta_path = os.path.join(bd, "meta.json")
            meta = {}
            if os.path.isfile(meta_path):
                try:
                    with open(meta_path) as f:
                        meta = json.load(f)
                except Exception:
                    pass
            total = sum(f.get("size", 0) for f in meta.get("files", {}).values())
            out.append({
                "instance": name, "id": bid,
                "created": meta.get("created"), "mode": meta.get("mode"),
                "redis_version": meta.get("redis_version"),
                "comment": meta.get("comment", ""),
                "files": sorted(meta.get("files", {}).keys()),
                "size": total,
                "verified": bool(meta.get("integrity", {}).get("ok", False)),
            })
    return out


def get_backup(inst_name, bid):
    bd = _instance_backup_dir(inst_name, bid)
    if not os.path.isdir(bd):
        raise RuntimeError(f"backup '{bid}' non trovato per '{inst_name}'")
    meta_path = os.path.join(bd, "meta.json")
    meta = {}
    if os.path.isfile(meta_path):
        with open(meta_path) as f:
            meta = json.load(f)
    return bd, meta


def verify_backup(inst_name, bid):
    """Ricalcola e verifica i checksum dei file del backup (NON distruttiva).

    F-005: la verifica NON modifica mai i file del backup. Per l'AOF viene
    eseguito un redis-check-aof di SOLA LETTURA sul file originale; se il
    file risulta troncato/corrotto lo segnala senza ripararlo (la
    riparazione è un'operazione separata: repair_backup)."""
    bd, meta = get_backup(inst_name, bid)
    results = {}
    ok = True
    for fn, info in (meta.get("files") or {}).items():
        p = os.path.join(bd, fn)
        if not os.path.isfile(p):
            results[fn] = {"ok": False, "error": "file mancante"}
            ok = False
            continue
        actual = _sha256(p)
        results[fn] = {"ok": actual == info.get("sha256"),
                       "expected": info.get("sha256"), "actual": actual}
        if actual != info.get("sha256"):
            ok = False
    # verifica strutturale RDB (redis-check-rdb) se presente
    rdb = os.path.join(bd, "dump.rdb")
    if os.path.isfile(rdb):
        checker = shutil.which("redis-check-rdb")
        if checker:
            r = subprocess.run([checker, rdb], capture_output=True, text=True)
            results["dump.rdb"] = {**results.get("dump.rdb", {}),
                                   "rdb_check": r.returncode == 0,
                                   "rdb_check_output": (r.stdout + r.stderr)[-200:]}
            if r.returncode != 0:
                ok = False
    # verifica AOF di sola lettura: MAI --fix sul backup (F-005)
    aof = os.path.join(bd, "appendonlydir")
    if os.path.isdir(aof):
        checker = shutil.which("redis-check-aof")
        manifest = os.path.join(aof, "appendonly.aof.manifest")
        if checker and os.path.isfile(manifest):
            r = subprocess.run([checker, manifest], capture_output=True,
                               text=True)
            results["appendonlydir"] = {
                "aof_check": r.returncode == 0,
                "aof_check_output": (r.stdout + r.stderr)[-200:],
                "note": ("se aof_check=false il backup resta come copiato; "
                         "usare la riparazione esplicita (repair_backup)")}
            if r.returncode != 0:
                # il backup è integro come copia (hash coerenti) ma l'AOF
                # ha una coda troncata: segnalato, non riparato qui
                results["appendonlydir"]["repairable"] = True
    return {"instance": inst_name, "id": bid, "ok": ok, "files": results}


def repair_backup(inst_name, bid, confirm=False):
    """F-005: riparazione AOF esplicita e separata, MAI sul file originale.

    1. copia di lavoro isolata dell'appendonlydir;
    2. redis-check-aof --fix SOLO sulla copia;
    3. verifica della copia riparata;
    4. sostituzione nel backup con hash ricalcolati e metadati aggiornati;
    5. l'originale riparabile viene conservato come .orig-<ts>."""
    if not confirm:
        raise RuntimeError("conferma esplicita richiesta (confirm=true)")
    with lock.locked_store() as st:
        bd, meta = get_backup(inst_name, bid)
        aof = os.path.join(bd, "appendonlydir")
        manifest = os.path.join(aof, "appendonly.aof.manifest")
        checker = shutil.which("redis-check-aof")
        if not (os.path.isdir(aof) and os.path.isfile(manifest) and checker):
            raise RuntimeError("questo backup non contiene un AOF riparabile")
        # 1. copia di lavoro isolata (in /tmp, mai dentro il backup)
        work = tempfile.mkdtemp(prefix="prm-aof-fix-")
        work_aof = os.path.join(work, "appendonlydir")
        try:
            shutil.copytree(aof, work_aof, symlinks=True)
            wmanifest = os.path.join(work_aof, "appendonly.aof.manifest")
            # 2. fix sulla copia (conferma esplicita su stdin: lo strumento
            # chiede 'Continue? [y/N]' e non deve bloccare il manager)
            r = subprocess.run([checker, "--fix", wmanifest],
                               capture_output=True, text=True, timeout=120,
                               input="y\n")
            if r.returncode != 0:
                raise RuntimeError("riparazione AOF fallita: " +
                                   (r.stdout + r.stderr)[-300:])
            # 3. verifica della copia riparata
            v = subprocess.run([checker, wmanifest], capture_output=True,
                               text=True, timeout=120)
            if v.returncode != 0:
                raise RuntimeError("copia riparata non verificabile: " +
                                   (v.stdout + v.stderr)[-300:])
            # 4. conserva l'originale e sostituisce con la copia riparata
            stamp = time.strftime("%Y%m%d-%H%M%S")
            orig = aof + f".orig-{stamp}"
            shutil.move(aof, orig)
            shutil.copytree(work_aof, aof, symlinks=True)
            # 5. hash ricalcolati e metadati aggiornati
            files = dict(meta.get("files") or {})
            for root, _dirs, fns in os.walk(aof):
                for fn in fns:
                    p = os.path.join(root, fn)
                    rel = os.path.relpath(p, bd)
                    files[rel] = {"sha256": _sha256(p),
                                  "size": os.path.getsize(p)}
            meta["files"] = files
            meta["repair"] = {"repaired_at": _now(),
                              "original_kept_as": os.path.basename(orig),
                              "check_after_fix": True}
            meta["integrity"] = {"ok": True,
                                 "verified_at": _now(),
                                 "source": "repair_backup"}
            with open(os.path.join(bd, "meta.json"), "w") as f:
                json.dump(meta, f, indent=2, sort_keys=True)
            st.log_event("warning", f"istanza '{inst_name}': backup {bid} "
                                    f"AOF riparato (originale conservato)")
            return {"repaired": True, "instance": inst_name, "id": bid,
                    "original": os.path.basename(orig)}
        finally:
            shutil.rmtree(work, ignore_errors=True)


def create_backup(name, mode="full", comment=""):
    """Crea un backup consistente dell'istanza (mode: full|rdb|aof)."""
    if mode not in ("full", "rdb", "aof"):
        raise RuntimeError(f"modalità '{mode}' non valida (full|rdb|aof)")
    with lock.locked_store() as st:
        inst = st.data["instances"].get(name)
        if not inst:
            raise RuntimeError(f"istanza '{name}' non trovata")
        active = instances.status(name).get("active") == "active"
        if not active:
            raise RuntimeError(f"istanza '{name}' non attiva: avviarla per il backup")
        bid = "b" + _seq()
        bd = _instance_backup_dir(name, bid)
        os.makedirs(bd, exist_ok=True, mode=0o750)

        files = {}
        triggers = {}

        # RDB consistente: BGSAVE + attesa + copia
        if mode in ("full", "rdb"):
            _cli(inst, "BGSAVE")
            ok = _wait_bgsave(inst)
            triggers["bgsave_completed"] = ok
            src = os.path.join(inst["data_dir"], "dump.rdb")
            if os.path.isfile(src):
                dst = os.path.join(bd, "dump.rdb")
                shutil.copy2(src, dst)
                files["dump.rdb"] = {"sha256": _sha256(dst),
                                     "size": os.path.getsize(dst)}

        # AOF consistente (solo se abilitato): BGREWRITEAOF + attesa + copia
        appendonly = False
        try:
            appendonly = str(instances.live_config(name).get("appendonly", "")).lower() == "yes"
        except Exception:
            appendonly = False
        if mode in ("full", "aof") and appendonly:
            _cli(inst, "BGREWRITEAOF")
            ok = _wait_aof_rewrite(inst)
            triggers["aof_rewrite_completed"] = ok
            src = os.path.join(inst["data_dir"], "appendonlydir")
            if os.path.isdir(src):
                dst = os.path.join(bd, "appendonlydir")
                shutil.copytree(src, dst, symlinks=True)
                for root, _dirs, fns in os.walk(dst):
                    for fn in fns:
                        p = os.path.join(root, fn)
                        rel = os.path.relpath(p, bd)
                        files[rel] = {"sha256": _sha256(p),
                                      "size": os.path.getsize(p)}
        elif mode == "aof":
            raise RuntimeError(f"istanza '{name}': appendonly non abilitato, "
                               f"backup AOF non applicabile")

        # configurazione e ACL (sempre)
        for src_name in ("redis.conf", "users.acl"):
            src = os.path.join(inst["conf_dir"], src_name)
            if os.path.isfile(src):
                dst = os.path.join(bd, src_name)
                shutil.copy2(src, dst)
                files[src_name] = {"sha256": _sha256(dst),
                                   "size": os.path.getsize(dst)}

        # dataset atteso (per la verifica post-restore)
        dataset = _dataset_snapshot(inst)

        meta = {
            "format": 2,
            "instance": name, "id": bid, "created": _now(), "mode": mode,
            "redis_version": inst.get("version"),
            "binary": inst.get("binary"),
            "comment": comment,
            "files": files,
            "triggers": triggers,
            "persistence": {
                "aof_included": bool(appendonly),
                "rdb_included": "dump.rdb" in files,
            },
            "dataset": dataset,
        }
        with open(os.path.join(bd, "meta.json"), "w") as f:
            json.dump(meta, f, indent=2, sort_keys=True)
        os.chmod(bd, 0o750)

        # verifica immediata di integrità
        ver = verify_backup(name, bid)
        meta["integrity"] = {"ok": ver["ok"], "verified_at": _now()}
        with open(os.path.join(bd, "meta.json"), "w") as f:
            json.dump(meta, f, indent=2, sort_keys=True)
        if not ver["ok"]:
            shutil.rmtree(bd, ignore_errors=True)
            raise RuntimeError("backup non integro dopo la verifica: "
                               + json.dumps(ver, default=str))

        # manifest SHA256SUMS (portabile, oltre a meta.json)
        with open(os.path.join(bd, "SHA256SUMS"), "w") as f:
            for fn in sorted(files):
                f.write(f"{files[fn]['sha256']}  {fn}\n")

        _trim_backups(st, name)
        try:
            last = write_last_backup(name, bid)
        except RuntimeError as e:
            st.log_event("warning", f"istanza '{name}': LAST_BACKUP non "
                                    f"aggiornato: {e}")
            last = None
        st.log_event("info", f"istanza '{name}': backup {bid} creato "
                             f"(mode={mode}, {len(files)} file)")
        return {"instance": name, "id": bid, "created": meta["created"],
                "mode": mode, "files": sorted(files.keys()),
                "size": sum(f["size"] for f in files.values()),
                "verified": True, "last_backup": last,
                "dataset": dataset}


def _dataset_snapshot(inst):
    """Conteggio chiavi/db e DBSIZE dell'istanza (per verifica post-restore)."""
    try:
        info = _cli(inst, "INFO", "keyspace", timeout=10)
        if info.returncode != 0:
            return None
        keyspace = {}
        dbsize = 0
        for line in info.stdout.splitlines():
            if ":" not in line or line.startswith("#"):
                continue
            db, _, fields = line.partition(":")
            entry = {}
            for pair in fields.split(","):
                k, _, v = pair.partition("=")
                entry[k.strip()] = v.strip()
            try:
                n = int(entry.get("keys", 0))
            except ValueError:
                n = 0
            keyspace[db] = entry
            dbsize += n
        return {"dbsize": dbsize, "keyspace": keyspace}
    except Exception:
        return None


def _trim_backups(st, name):
    """Retenzione backup per istanza.

    Priorità: backup_policy.keep dell'istanza, poi backup_keep globale
    (default 7). I backup rimossi dalla retention aggiornano LAST_BACKUP
    se lo indicavano."""
    inst = st.data["instances"].get(name, {})
    policy = inst.get("backup_policy") or {}
    if policy.get("keep") is not None:
        try:
            keep = int(policy["keep"])
        except (TypeError, ValueError):
            keep = 7
    else:
        try:
            keep = int(st.data.get("settings", {}).get("backup_keep", 7))
        except (TypeError, ValueError):
            keep = 7
    if keep < 1:
        keep = 1
    base = os.path.join(BACKUP_ROOT, name)
    if not os.path.isdir(base):
        return
    entries = sorted(
        (os.path.join(base, e) for e in os.listdir(base)
         if os.path.isdir(os.path.join(base, e))),
        key=os.path.getmtime, reverse=True)
    removed = []
    for old in entries[keep:]:
        removed.append(os.path.basename(old))
        shutil.rmtree(old, ignore_errors=True)
    for bid in removed:
        clear_last_backup_if(name, bid)
    if removed:
        st.data.setdefault("logs", []).append({
            "ts": _now(), "level": "info",
            "message": f"istanza '{name}': retention backup (keep={keep}) "
                       f"rimossi {len(removed)}"})


def delete_backup(inst_name, bid):
    with lock.locked_store() as st:
        bd, _meta = get_backup(inst_name, bid)
        shutil.rmtree(bd, ignore_errors=True)
        clear_last_backup_if(inst_name, bid)
        st.log_event("warning", f"istanza '{inst_name}': backup {bid} eliminato")
        return True


def preview_restore(inst_name, bid, target=None):
    """Anteprima di un ripristino: metadati, integrità, compatibilità."""
    bd, meta = get_backup(inst_name, bid)
    ver = verify_backup(inst_name, bid)
    st = get_store()
    compat = {}
    # F-005b: un backup SENZA file dati (dump.rdb/appendonlydir) produrrebbe
    # un dataset vuoto: segnalato in preview e bloccato nel restore
    data_files = [f for f in (meta.get("files") or {})
                  if f == "dump.rdb" or f.startswith("appendonlydir/")]
    if not data_files:
        compat["warning"] = ("il backup NON contiene file dati (dump.rdb/"
                             "appendonlydir): il ripristino lascerebbe un "
                             "dataset vuoto (consentito solo con "
                             "allow_empty=true)")
    if target and target != inst_name:
        compat["target"] = target
        compat["new_instance"] = not (target in st.data["instances"])
        compat["note"] = ("il ripristino crea una NUOVA istanza dedicata "
                          "(mai sovrascrittura di un'altra istanza)")
        if target in st.data["instances"]:
            compat["error"] = "target già esistente: il ripristino non può sovrascrivere un'altra istanza"
    else:
        target_inst = st.data["instances"].get(inst_name)
        backup_ver = (meta.get("redis_version") or "").split(".")[:2]
        live_ver = (target_inst.get("version") or "").split(".")[:2]
        if backup_ver and live_ver and backup_ver > live_ver:
            compat["error"] = (f"versione del backup ({meta.get('redis_version')}) "
                               f"più recente dell'istanza ({target_inst.get('version')}): "
                               f"ripristino rifiutato")
        elif backup_ver and live_ver and backup_ver < live_ver:
            compat["warning"] = (f"backup di Redis {meta.get('redis_version')} "
                                 f"su istanza {target_inst.get('version')}: "
                                 f"aggiornamento implicito all'avvio")
    return {"instance": inst_name, "id": bid, "meta": {
        "created": meta.get("created"), "mode": meta.get("mode"),
        "redis_version": meta.get("redis_version"),
        "files": meta.get("files"), "comment": meta.get("comment", "")},
        "data_files": data_files,
        "integrity": ver, "compatibility": compat}


def restore_backup(inst_name, bid, target=None, confirm=False,
                   allow_empty=False):
    """Ripristina un backup. Richiede conferma esplicita.

    - target assente o == istanza: ripristino IN LOCO con rollback;
    - target diverso: viene creata una nuova istanza dedicata (mai
      sovrascrivere un'altra istanza o directory);
    - backup senza file dati: rifiutato salvo allow_empty=true (F-005b)."""
    if not confirm:
        raise RuntimeError("conferma esplicita richiesta (confirm=true)")
    preview = preview_restore(inst_name, bid, target=target)
    if preview["compatibility"].get("error"):
        raise RuntimeError("ripristino non compatibile: " +
                           preview["compatibility"]["error"])
    if not preview["integrity"]["ok"]:
        raise RuntimeError("backup non integro: ripristino rifiutato")
    if not preview["data_files"] and not allow_empty:
        raise RuntimeError(
            "backup senza file dati: il ripristino produrrebbe un dataset "
            "vuoto; confermare esplicitamente con allow_empty=true")
    if target and target != inst_name:
        return _restore_to_new(inst_name, bid, target)
    return _restore_in_place(inst_name, bid)


def _restore_to_new(inst_name, bid, target):
    """Ripristino su una nuova istanza dedicata (mai su istanze esistenti).

    Il restore completo (1.2.0) ricrea anche configurazione e utenti ACL del
    backup sulla nuova istanza, mantenendo l'IDENTITÀ nuova (requirepass e
    utente default rigenerati, mai ereditati)."""
    with lock.locked_store() as st:
        if target in st.data["instances"]:
            raise RuntimeError(f"target '{target}' già esistente: il ripristino "
                               f"non sovrascrive mai un'altra istanza")
        src = st.data["instances"].get(inst_name)
        if not src:
            raise RuntimeError(f"istanza sorgente '{inst_name}' non trovata")
        bd, meta = get_backup(inst_name, bid)
        try:
            from . import instances as I
            from .redisconf import RedisConf
            spec = {"name": target, "binary": meta.get("binary") or src.get("binary"),
                    "version": meta.get("redis_version") or src.get("version"),
                    "port": None,
                    "bind": src.get("bind"),
                    "resources": src.get("resources", {}),
                    "description": f"restore del backup {bid} di {inst_name}"}
            inst = I._create_locked(st, spec, start=False, enable=False)
            # 1. configurazione del backup con identità della nuova istanza
            IDENTITY = ("bind", "port", "dir", "pidfile", "logfile",
                        "aclfile", "requirepass", "unixsocket",
                        "supervised", "daemonize")
            conf_bak = os.path.join(bd, "redis.conf")
            if os.path.isfile(conf_bak):
                with open(conf_bak) as f:
                    bak_conf = RedisConf(text=f.read())
                # template della NUOVA istanza (identità nuova) letto come
                # TESTO: non come percorso (bug 1.2.0-rc1 corretto)
                with open(inst["conf_path"]) as f:
                    new_conf = RedisConf(text=f.read())
                # sovrascrive il modello base con le direttive del backup
                for e in bak_conf.entries:
                    if e.kind == "directive" and e.name not in IDENTITY \
                            and e.name != "include":
                        new_conf.set(e.name, " ".join(e.args))
                # identità NUOVA: percorsi, porta e requirepass della nuova
                # istanza (mai le credenziali del backup)
                for name in IDENTITY:
                    v = new_conf.get(name)
                    if v is None:
                        new_conf.delete(name)
                new_conf.save(inst["conf_path"])
                try:
                    shutil.chown(inst["conf_path"], user="root",
                                 group=inst["system_user"])
                    os.chmod(inst["conf_path"], 0o640)
                except (OSError, LookupError):
                    pass
            # 2. utenti ACL del backup (escluso default: resta quello nuovo)
            acl_bak = os.path.join(bd, "users.acl")
            if os.path.isfile(acl_bak):
                with open(acl_bak) as f:
                    inst["acl_users"] = parse_acl_users(f.read())
                from . import acl as aclmod
                aclmod.write_acl_file(target)
            # 3. dati del backup
            _copy_files(bd, inst["data_dir"], ["dump.rdb", "appendonlydir"])
            I._chown_tree(inst["data_dir"], inst["system_user"])
            if src.get("enabled"):
                inst["enabled"] = True
                st.save()
                I.control(target, "enable")
            else:
                st.save()
            # 4. avvio e verifica post-restore (risposta + dataset)
            I.control(target, "start")
            I._wait_ready(inst)
            info = I.live_info(target)
            if not info:
                raise RuntimeError("verifica post-restore fallita: istanza non risponde")
            verify = _verify_dataset(target, meta)
            st.log_event("warning", f"istanza '{target}' creata dal backup {bid} "
                                    f"di '{inst_name}'")
            return {"restored": True, "target": target, "source": inst_name,
                    "backup": bid, "verification": verify,
                    "info": {"redis_version": info.get("redis_version"),
                             "used_memory_human": info.get("used_memory_human")}}
        except Exception as e:
            try:
                if target in st.data["instances"]:
                    from . import instances as I
                    I._delete_locked(st, target, keep_data=False)
            except Exception:
                pass
            raise RuntimeError(f"ripristino su '{target}' fallito e annullato: {e}")


def _verify_dataset(instance_name, meta):
    """Confronta il dataset attuale con quello registrato nel backup."""
    st = get_store()
    inst = st.data["instances"].get(instance_name)
    expected = meta.get("dataset")
    actual = _dataset_snapshot(inst) if inst else None
    out = {"expected": expected, "actual": actual, "match": None}
    if expected is None:
        out["note"] = "dataset atteso non registrato nel backup"
    elif actual is None:
        out["note"] = "dataset attuale non leggibile"
    else:
        out["match"] = int(expected.get("dbsize", 0)) == int(actual.get("dbsize", 0))
        if not out["match"]:
            out["note"] = (f"DBSIZE atteso {expected.get('dbsize')}, "
                           f"effettivo {actual.get('dbsize')}")
    return out


def parse_acl_users(acl_text):
    """Parser delle righe utente generate dal manager (formato users.acl).

    Ritorna i dict utente per lo store (password = hash SHA-256, mai in
    chiaro); la riga dell'utente default viene ignorata: il default della
    nuova istanza è sempre quello generato con identità propria."""
    users = []
    for line in acl_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2 or parts[0] != "user":
            continue
        name = parts[1]
        if name == "default":
            continue
        u = {"name": name, "on": True, "password": None,
             "keys": [], "channels": [], "commands": "+@all",
             "selectors": [], "comment": "restored"}
        idx = 2
        if idx < len(parts) and parts[idx] == "reset":
            idx += 1
        if idx < len(parts) and parts[idx] in ("on", "off"):
            u["on"] = parts[idx] == "on"
            idx += 1
        if idx < len(parts):
            tok = parts[idx]
            if tok == "nopass":
                u["nopass"] = True
                idx += 1
            elif len(tok) > 1 and tok[0] in ("#", ">"):
                u["password"] = tok[1:]
                idx += 1
            elif len(tok) == 64 and all(c in "0123456789abcdef" for c in tok):
                u["password"] = tok
                idx += 1
        cmds = []
        while idx < len(parts):
            tok = parts[idx]
            if tok.startswith("~") and len(tok) > 1:
                u["keys"].append(tok[1:])
            elif tok.startswith("&") and len(tok) > 1:
                u["channels"].append(tok[1:])
            elif tok.startswith("("):
                sel = {"keys": [], "channels": [], "commands": "+@all"}
                group = tok[1:]
                while not group.endswith(")") and idx + 1 < len(parts):
                    idx += 1
                    group += " " + parts[idx]
                for t in group[:-1].split():
                    if t.startswith("~") and len(t) > 1:
                        sel["keys"].append(t[1:])
                    elif t.startswith("&") and len(t) > 1:
                        sel["channels"].append(t[1:])
                    else:
                        sel["commands"] = t
                u["selectors"].append(sel)
            else:
                cmds.append(tok)
            idx += 1
        if cmds:
            u["commands"] = " ".join(cmds)
        users.append(u)
    return users


def _restore_in_place(inst_name, bid):
    """Ripristino in loco con rollback dei dati precedenti su errore."""
    with lock.locked_store() as st:
        inst = st.data["instances"].get(inst_name)
        if not inst:
            raise RuntimeError(f"istanza '{inst_name}' non trovata")
        bd, _meta = get_backup(inst_name, bid)
        from . import instances as I
        data_dir = inst["data_dir"]
        was_active = I.status(inst_name).get("active") == "active"
        stamp = time.strftime("%Y%m%d-%H%M%S")
        aside = data_dir + f".restore-bak-{stamp}"
        os.makedirs(aside, exist_ok=True, mode=0o750)
        try:
            I.control(inst_name, "stop")
            # mette da parte i dati correnti (rollback)
            for fn in os.listdir(data_dir):
                p = os.path.join(data_dir, fn)
                if os.path.isdir(p):
                    shutil.move(p, os.path.join(aside, fn))
                else:
                    shutil.move(p, aside)
            # copia i dati del backup
            _copy_files(bd, data_dir, ["dump.rdb", "appendonlydir"])
            I._chown_tree(data_dir, inst["system_user"])
            st.save()
            # avvio e verifica
            I.control(inst_name, "start")
            I._wait_ready(inst)
            info = I.live_info(inst_name)
            if not info:
                raise RuntimeError("verifica post-restore fallita: istanza non risponde")
            verify = _verify_dataset(inst_name, _meta)
            st.log_event("warning", f"istanza '{inst_name}': ripristinato backup "
                                    f"{bid} (precedente stato in {aside})")
            return {"restored": True, "instance": inst_name, "backup": bid,
                    "rollback_dir": aside, "verification": verify,
                    "info": {"redis_version": info.get("redis_version"),
                             "used_memory_human": info.get("used_memory_human")}}
        except Exception as e:
            # rollback dei dati precedenti
            try:
                I.control(inst_name, "stop")
                for fn in ("dump.rdb", "appendonlydir"):
                    p = os.path.join(data_dir, fn)
                    if os.path.isdir(p):
                        shutil.rmtree(p, ignore_errors=True)
                    elif os.path.exists(p):
                        os.unlink(p)
                for fn in os.listdir(aside):
                    shutil.move(os.path.join(aside, fn), data_dir)
                I._chown_tree(data_dir, inst["system_user"])
                I.control(inst_name, "start")
                I._wait_ready(inst)
            except Exception:
                pass
            raise RuntimeError(f"ripristino fallito e dati precedenti ripristinati: {e}")


def _copy_files(bd, data_dir, names):
    for fn in names:
        s = os.path.join(bd, fn)
        if not os.path.exists(s):
            continue
        d = os.path.join(data_dir, fn)
        if os.path.isdir(s):
            if os.path.exists(d):
                shutil.rmtree(d, ignore_errors=True)
            shutil.copytree(s, d, symlinks=True)
        else:
            shutil.copy2(s, d)


# ---------------------------------------------------------------------------
# Policy backup automatici: systemd timer per istanza (frequenza + retention)
# ---------------------------------------------------------------------------
FREQUENCIES = {
    "hourly": "*-*-* *:17:00",
    "daily": "*-*-* 03:10:00",
    "weekly": "Mon *-*-* 03:20:00",
}


def _timer_unit(name):
    return f"{paths.BACKUP_TIMER_PREFIX}{name}.timer"


def _timer_service_unit(name):
    return f"{paths.BACKUP_TIMER_PREFIX}{name}.service"


def _timer_paths(name):
    return (os.path.join(paths.SYS_UNIT_DIR, _timer_unit(name)),
            os.path.join(paths.SYS_UNIT_DIR, _timer_service_unit(name)))


def get_backup_policy(name):
    """Policy corrente dell'istanza (con lo stato reale del timer systemd)."""
    with lock.locked_store() as st:
        inst = st.data["instances"].get(name)
        if not inst:
            raise RuntimeError(f"istanza '{name}' non trovata")
        policy = dict(inst.get("backup_policy") or {})
        policy.setdefault("enabled", False)
        policy.setdefault("frequency", "daily")
        policy.setdefault("mode", "full")
        policy.setdefault("keep", None)
        policy["timer"] = _timer_unit(name)
        policy["timer_active"] = _timer_active(name)
        policy["next_run"] = _next_run(name)
        return policy


def _timer_active(name):
    r = subprocess.run(["systemctl", "is-active", _timer_unit(name)],
                       capture_output=True, text=True)
    return r.stdout.strip() == "active"


def _next_run(name):
    try:
        r = subprocess.run(
            ["systemctl", "show", _timer_unit(name),
             "-p", "NextElapseUSecRealtime", "--value"],
            capture_output=True, text=True, timeout=5)
        v = r.stdout.strip()
        if v and v != "0":
            import datetime
            return datetime.datetime.fromtimestamp(
                int(v) / 1_000_000).strftime("%Y-%m-%dT%H:%M:%S")
    except Exception:
        pass
    return None


def validate_policy(spec):
    freq = str(spec.get("frequency", "daily"))
    mode = str(spec.get("mode", "full"))
    if mode not in ("full", "rdb", "aof"):
        raise RuntimeError(f"modalità backup '{mode}' non valida (full|rdb|aof)")
    if freq not in FREQUENCIES and not _valid_calendar_spec(freq):
        raise RuntimeError(
            f"frequenza '{freq}' non valida (hourly|daily|weekly|OnCalendar=...)")
    keep = spec.get("keep")
    if keep is not None:
        try:
            keep = int(keep)
            if keep < 1 or keep > 5000:
                raise ValueError
        except (TypeError, ValueError):
            raise RuntimeError("keep deve essere un intero 1-5000")
    return {"frequency": freq, "mode": mode,
            "keep": keep, "enabled": bool(spec.get("enabled", False))}


def _valid_calendar_spec(spec):
    """Accetta specifiche OnCalendar systemd ragionevoli (senza eseguirle)."""
    if not spec or not isinstance(spec, str) or len(spec) > 256:
        return False
    if any(c in spec for c in "\n\r\x00"):
        return False
    # formati noti: 'daily', 'Mon..Fri *-*-* 22:00', '*-*-* *:0/15', '00:30'
    if spec in ("hourly", "daily", "weekly", "monthly", "yearly",
                "minutely", "quarterly", "semiannually"):
        return True
    import re as _re
    if _re.fullmatch(r"[0-9]{1,2}:[0-9]{2}", spec):
        return True
    # una specifica calendario deve contenere almeno un '*' o una cifra
    # (rifiuta parole arbitrarie come 'boh')
    if not any(c.isdigit() or c == "*" for c in spec):
        return False
    parts = spec.split()
    for p in parts:
        if not _re.fullmatch(
                r"[\w~.,*:/\-]+(?:\(\w+\))?|\d{1,2}:\d{2}", p or ""):
            return False
    return bool(parts)


def set_backup_policy(name, spec, sync=True):
    """Salva la policy e (se sync) genera/rimuove il timer systemd."""
    policy = validate_policy(spec)
    with lock.locked_store() as st:
        inst = st.data["instances"].get(name)
        if not inst:
            raise RuntimeError(f"istanza '{name}' non trovata")
        inst["backup_policy"] = policy
        st.save()
        if sync:
            try:
                sync_backup_timer(name)
            except RuntimeError as e:
                st.log_event("error", f"istanza '{name}': timer backup non "
                                      f"applicato: {e}")
                raise
        st.log_event("info", f"istanza '{name}': policy backup aggiornata "
                             f"(enabled={policy['enabled']}, "
                             f"frequency={policy['frequency']}, "
                             f"mode={policy['mode']}, keep={policy['keep']})")
        return get_backup_policy(name)


def _render_timer_units(name, policy, prm_home):
    """Genera il contenuto di timer e service (funzione pura, testabile).

    Il service eredita gli override PRM_* attivi (test isolati, unit
    personalizzate): senza di essi il processo userebbe i prefissi di
    default e non troverebbe l'istanza corretta."""
    freq = policy["frequency"]
    calendar = FREQUENCIES.get(freq, freq)
    mode = policy["mode"]
    timer = f"""\
[Unit]
Description=Backup automatico Redis istanza {name} (pve-redis-manager)

[Timer]
OnCalendar={calendar}
RandomizedDelaySec=180
Persistent=true

[Install]
WantedBy=timers.target
"""
    env_lines = [f"Environment=PRM_HOME={prm_home}"]
    for k, v in sorted(os.environ.items()):
        if k.startswith("PRM_") and k != "PRM_HOME" and v:
            env_lines.append(f"Environment={k}={v}")
    service = f"""\
[Unit]
Description=Esegue il backup pianificato dell'istanza Redis {name}

[Service]
Type=oneshot
{"\n".join(env_lines)}
ExecStart={prm_home}/bin/prm backup run {name} --mode {mode}
"""
    return timer, service


def sync_backup_timer(name):
    """Genera/aggiorna/rimuove il timer systemd coerente con la policy."""
    with lock.locked_store() as st:
        inst = st.data["instances"].get(name)
        if not inst:
            raise RuntimeError(f"istanza '{name}' non trovata")
        policy = inst.get("backup_policy") or {}
        tpath, spath = _timer_paths(name)
        if not policy.get("enabled"):
            # disabilitato: rimuove le unit del timer se presenti
            if os.path.exists(tpath) or os.path.exists(spath):
                for u in (_timer_unit(name), _timer_service_unit(name)):
                    subprocess.run(["systemctl", "stop", u],
                                   capture_output=True)
                    subprocess.run(["systemctl", "disable", u],
                                   capture_output=True)
                for p in (tpath, spath):
                    if os.path.exists(p):
                        os.unlink(p)
                subprocess.run(["systemctl", "daemon-reload"], check=True)
                st.log_event("info", f"istanza '{name}': timer backup rimosso")
            return {"timer": _timer_unit(name), "active": False}
        timer_text, service_text = _render_timer_units(
            name, policy, paths.PRM_HOME)
        changed = False
        for path, text in ((tpath, timer_text), (spath, service_text)):
            old = ""
            if os.path.isfile(path):
                with open(path) as f:
                    old = f.read()
            if old != text:
                tmp = path + ".tmp"
                with open(tmp, "w") as f:
                    f.write(text)
                os.replace(tmp, path)
                os.chmod(path, 0o644)
                changed = True
        if changed:
            subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", _timer_unit(name)],
                       capture_output=True, text=True)
        subprocess.run(["systemctl", "start", _timer_unit(name)],
                       capture_output=True, text=True)
        st.log_event("info", f"istanza '{name}': timer backup attivo "
                             f"({policy['frequency']}, mode={policy['mode']})")
        return {"timer": _timer_unit(name), "active": _timer_active(name),
                "next_run": _next_run(name)}


def run_backup_once(name, mode=None, comment="timer"):
    """Esegue subito il backup secondo la policy (usato dal timer e dall'API)."""
    with lock.locked_store() as st:
        inst = st.data["instances"].get(name)
        if not inst:
            raise RuntimeError(f"istanza '{name}' non trovata")
        policy = inst.get("backup_policy") or {}
        mode = mode or policy.get("mode", "full")
    result = create_backup(name, mode=mode, comment=comment)
    get_store().log_event("info", f"istanza '{name}': backup schedulato "
                                  f"eseguito ({mode})")
    return result
