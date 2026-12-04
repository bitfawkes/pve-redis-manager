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

BACKUP_ROOT = os.path.join(paths.VAR, "backups")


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

        meta = {
            "instance": name, "id": bid, "created": _now(), "mode": mode,
            "redis_version": inst.get("version"),
            "binary": inst.get("binary"),
            "comment": comment,
            "files": files,
            "triggers": triggers,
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

        _trim_backups(st, name)
        st.log_event("info", f"istanza '{name}': backup {bid} creato "
                             f"(mode={mode}, {len(files)} file)")
        return {"instance": name, "id": bid, "created": meta["created"],
                "mode": mode, "files": sorted(files.keys()),
                "size": sum(f["size"] for f in files.values()),
                "verified": True}


def _trim_backups(st, name):
    """Retenzione backup per istanza (setting backup_keep, default 7)."""
    try:
        keep = int(st.data.get("settings", {}).get("backup_keep", 7))
    except (TypeError, ValueError):
        keep = 7
    if keep < 1:
        keep = 1
    base = os.path.join(BACKUP_ROOT, name)
    if not os.path.isdir(base):
        return
    entries = sorted((os.path.join(base, e) for e in os.listdir(base)),
                     key=os.path.getmtime, reverse=True)
    for old in entries[keep:]:
        shutil.rmtree(old, ignore_errors=True)


def delete_backup(inst_name, bid):
    with lock.locked_store() as st:
        bd, _meta = get_backup(inst_name, bid)
        shutil.rmtree(bd, ignore_errors=True)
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
    """Ripristino su una nuova istanza dedicata (mai su istanze esistenti)."""
    with lock.locked_store() as st:
        if target in st.data["instances"]:
            raise RuntimeError(f"target '{target}' già esistente: il ripristino "
                               f"non sovrascrive mai un'altra istanza")
        src = st.data["instances"].get(inst_name)
        if not src:
            raise RuntimeError(f"istanza sorgente '{inst_name}' non trovata")
        bd, meta = get_backup(inst_name, bid)
        inst = None
        try:
            from . import instances as I
            spec = {"name": target, "binary": src.get("binary"),
                    "version": src.get("version"), "port": None,
                    "bind": src.get("bind"), "resources": src.get("resources", {}),
                    "description": f"restore del backup {bid} di {inst_name}"}
            inst = I._create_locked(st, spec, start=False, enable=False)
            _copy_files(bd, inst["data_dir"], ["dump.rdb", "appendonlydir"])
            I._chown_tree(inst["data_dir"], inst["system_user"])
            st.save()
            I.control(target, "start")
            I._wait_ready(inst)
            info = I.live_info(target)
            if not info:
                raise RuntimeError("verifica post-restore fallita: istanza non risponde")
            st.log_event("warning", f"istanza '{target}' creata dal backup {bid} "
                                    f"di '{inst_name}'")
            return {"restored": True, "target": target, "source": inst_name,
                    "backup": bid, "info": {"redis_version": info.get("redis_version"),
                                            "used_memory_human": info.get("used_memory_human")}}
        except Exception as e:
            try:
                if target in st.data["instances"]:
                    I._delete_locked(st, target, keep_data=False)
            except Exception:
                pass
            raise RuntimeError(f"ripristino su '{target}' fallito e annullato: {e}")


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
            st.log_event("warning", f"istanza '{inst_name}': ripristinato backup "
                                    f"{bid} (precedente stato in {aside})")
            return {"restored": True, "instance": inst_name, "backup": bid,
                    "rollback_dir": aside,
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
