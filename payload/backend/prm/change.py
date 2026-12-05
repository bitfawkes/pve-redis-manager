"""Gestione controllata delle modifiche (change management).

Ciclo: modifica -> validazione -> diff -> impatto -> conferma -> applicazione
-> verifica -> rollback. Le modifiche che richiedono riavvio non vengono mai
applicate automaticamente senza conferma esplicita (allow_restart).
"""
import json
import os
import shutil
import subprocess
import time
import uuid

from . import caps as capslib
from . import instances
from . import lock
from . import paths
from . import secrets as secretmod
from . import validate
from .diff import structured_diff, unified_diff
from .redisconf import RedisConf
from .storage import get_store


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _seq():
    return time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def stage_config(instance_name, payload, actor="admin", comment="", profile=None):
    """Prepara una modifica: calcola diff, validazione e impatto. Non applica nulla."""
    with lock.locked_store():
        return _stage_config(instance_name, payload, actor=actor,
                             comment=comment, profile=profile)


def _stage_config(instance_name, payload, actor="admin", comment="", profile=None):
    inst = instances.get_instance(instance_name)
    st = get_store()
    with open(inst["conf_path"]) as f:
        old_text = f.read()

    if "text" in payload:
        new_text = payload["text"]
    elif "directives" in payload:
        conf = RedisConf(text=old_text)
        for name, value in payload["directives"].items():
            # F-001: un valore mascherato ("***") arrivato dal client NON
            # deve sovrascrivere la credenziale reale: la direttiva viene
            # mantenuta com'è (la rotazione passa da un valore esplicito)
            if secretmod.is_secret_directive(name) and \
                    value == secretmod.REDACT:
                continue
            if value is None or value == "":
                conf.delete(name)
            else:
                conf.set(name, value)
        new_text = conf.text()
    else:
        raise RuntimeError("payload mancante: usare 'text' o 'directives'")

    old_conf = RedisConf(text=old_text)
    new_conf = RedisConf(text=new_text)

    # F-001: se il testo inviato contiene requirepass mascherato ("***",
    # ad esempio da una risposta redatta riproposta in raw), si conserva la
    # password reale: una modifica non-password non deve MAI azzerare o
    # sostituire la credenziale con il segnaposto
    if new_conf.get("requirepass") == secretmod.REDACT:
        old_pw = old_conf.get("requirepass")
        if old_pw and old_pw != secretmod.REDACT:
            new_conf.set("requirepass", old_pw)
            new_text = new_conf.text()
            new_conf = RedisConf(text=new_text)

    # P0: requirepass obbligatorio — una modifica non può rimuovere
    # l'autenticazione amministrativa dell'istanza
    if not new_conf.get("requirepass"):
        raise RuntimeError("requirepass obbligatorio: la modifica lo rimuoverebbe "
                           "lasciando l'istanza senza autenticazione amministrativa")

    caps = capslib.capabilities_for(inst["version"])
    result = validate.validate_conf(new_text, version=inst["version"],
                                    boot_test=False, binary=inst["binary"])

    sdiff = structured_diff(old_conf, new_conf)
    udiff = unified_diff(old_text, new_text, a_label="attuale (disco)",
                         b_label="nuova (staged)")
    changed = {c["name"]: (c["old"], c["new"]) for c in sdiff["changed"]}
    for c in sdiff["added"]:
        changed[c["name"]] = (None, c["new"])
    for c in sdiff["removed"]:
        changed[c["name"]] = (c["old"], None)

    # F-004: una modifica di maxmemory viene confrontata con il limite
    # dell'unit systemd (MemoryMax): oltre il limite è ERRORE (OOM-kill),
    # sotto il margine di sicurezza (1.5x per fork/overhead) è WARNING
    if "maxmemory" in changed:
        from .redisconf import normalize_redis_value as _nrm
        _new = changed["maxmemory"][1]
        if _new not in (None, "", "0"):
            try:
                _mem = int(_nrm("maxmemory", str(_new)))
            except (TypeError, ValueError):
                _mem = 0
            if _mem > 0:
                unit_limit = instances._unit_memory_limit(instance_name)
                if unit_limit and _mem > unit_limit:
                    result.setdefault("errors", []).append(
                        {"type": "memory", "directive": "maxmemory",
                         "message": (f"maxmemory {_new} supera il MemoryMax "
                                     f"dell'unit ({unit_limit // 1024**2}M): "
                                     f"il processo verrebbe OOM-killed")})
                elif unit_limit and _mem * 1.5 > unit_limit:
                    result.setdefault("warnings", []).append(
                        {"type": "memory", "directive": "maxmemory",
                         "message": (f"margine ridotto: MemoryMax "
                                     f"({unit_limit // 1024**2}M) dovrebbe "
                                     f"essere ~1.5x maxmemory")})
    result["ok"] = not result.get("errors")
    impact = validate.classify_impact(changed, caps)

    change = {
        "id": "c" + _seq(),
        "instance": instance_name,
        "kind": "config",
        "actor": actor,
        "comment": comment,
        "profile": profile,
        "old_text": old_text,
        "new_text": new_text,
        "diff_structured": sdiff,
        "diff_unified": udiff,
        "impact": impact,
        "validation": {"ok": result["ok"], "errors": result["errors"],
                       "warnings": result["warnings"], "notes": result["notes"]},
        "status": "staged",
        "created": _now(),
    }
    st.data.setdefault("changes", {})[change["id"]] = change
    _trim_changes()
    st.save()
    st.log_event("info", f"istanza '{instance_name}': modifica {change['id']} "
                         f"in staging ({len(changed)} direttive) da {actor}")
    return change


def get_change(cid):
    st = get_store()
    if cid not in st.data.get("changes", {}):
        raise RuntimeError(f"modifica '{cid}' non trovata")
    return st.data["changes"][cid]


def list_changes(instance_name=None):
    st = get_store()
    out = []
    for c in st.data.get("changes", {}).values():
        if instance_name and c["instance"] != instance_name:
            continue
        out.append({k: c.get(k) for k in
                    ("id", "instance", "actor", "comment", "status",
                     "created", "applied_at", "impact", "validation")})
    return sorted(out, key=lambda c: c["created"], reverse=True)


def _trim_changes():
    st = get_store()
    ch = st.data.get("changes", {})
    if len(ch) > 200:
        keep = sorted(ch, key=lambda c: ch[c]["created"], reverse=True)[:200]
        st.data["changes"] = {k: ch[k] for k in keep}


def _trim_history(instance_name=None):
    """A12: applica history_keep anche alle directory di backup su disco.

    history_keep (default 50) limita i backup 'backup-<cid>' conservati per
    istanza in var/history: oltre la soglia i più vecchi vengono rimossi."""
    st = get_store()
    try:
        keep = int(st.data.get("settings", {}).get("history_keep", 50))
    except (TypeError, ValueError):
        keep = 50
    if keep < 1:
        keep = 1
    base = os.path.join(paths.HISTORY_DIR, instance_name)
    if not os.path.isdir(base):
        return
    entries = sorted(
        (os.path.join(base, e) for e in os.listdir(base)),
        key=os.path.getmtime, reverse=True)
    for old in entries[keep:]:
        try:
            shutil.rmtree(old, ignore_errors=True)
            st.data.setdefault("logs", []).append({
                "ts": _now(), "level": "info",
                "message": f"retention history: rimosso {old} (history_keep={keep})",
            })
        except OSError:
            pass
    del st.data["logs"][:-500]
    st.save()


def apply_change(cid, allow_restart=False, actor="admin"):
    """Applica una modifica in staging con verifica e rollback automatico.

    A04: la password ATTIVA viene catturata PRIMA della scrittura del disco:
    l'applicazione a caldo autentica con la password vecchia e applica
    requirepass per ultima; l'ACL default viene mantenuto coerente."""
    with lock.locked_store():
        return _apply_change(cid, allow_restart=allow_restart, actor=actor)


def _apply_change(cid, allow_restart=False, actor="admin"):
    change = get_change(cid)
    if change["status"] != "staged":
        raise RuntimeError(f"modifica '{cid}' non applicabile (stato: {change['status']})")
    if not change["validation"]["ok"]:
        raise RuntimeError("modifica non valida: correggere gli errori prima di applicare")
    inst = instances.get_instance(change["instance"])
    running = instances.status(change["instance"]).get("active") == "active"

    impact = change["impact"]
    needs_restart = impact.get("requires_restart", False) and running
    if needs_restart and not allow_restart:
        raise RuntimeError(
            f"la modifica richiede il riavvio di '{change['instance']}' "
            f"({len(impact['restart'])} direttive non applicabili a caldo). "
            f"Confermare esplicitamente con allow_restart=true.")

    # password ATTIVA (prima di toccare il disco) — A04
    old_active_pw = None
    if running:
        try:
            old_active_pw = instances.live_config(change["instance"]).get("requirepass")
        except Exception:
            old_active_pw = None

    # backup configurazione corrente su disco (history)
    backup_dir = os.path.join(paths.HISTORY_DIR, change["instance"],
                              "backup-" + change["id"])
    os.makedirs(backup_dir, exist_ok=True, mode=0o750)
    shutil.copy2(inst["conf_path"], os.path.join(backup_dir, "redis.conf"))
    with open(os.path.join(backup_dir, "meta.json"), "w") as f:
        json.dump({"change": cid, "actor": actor, "created": change["created"],
                   "applied_at": _now(), "comment": change["comment"]}, f, indent=2)

    hot_applied, hot_failed = [], []
    restart_done = False
    try:
        # 1. scrive la nuova configurazione su disco
        with open(inst["conf_path"], "w") as f:
            f.write(change["new_text"])
        _sync_default_acl(inst, change["new_text"])

        # 2. applicazione a caldo delle direttive modificabili
        if running:
            hot_applied, hot_failed = _hot_apply(inst, change["old_text"],
                                                 change["new_text"],
                                                 old_password=old_active_pw)
            if hot_failed:
                raise RuntimeError("applicazione a caldo parziale: " +
                                   "; ".join(hot_failed))

        # 3. riavvio se necessario
        if running and needs_restart:
            r = subprocess.run(["systemctl", "restart",
                                instances._unit_name(change["instance"])],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"riavvio fallito: {r.stderr.strip()}")
            restart_done = True
            instances._wait_ready(inst)

        # 4. verifica del servizio
        if running:
            info = instances.live_info(change["instance"])
            if not info:
                raise RuntimeError("verifica post-applicazione fallita: istanza non risponde")
            verification = {"ping": "PONG", "redis_version": info.get("redis_version"),
                            "uptime_seconds": info.get("uptime_seconds")}
        else:
            verification = {"note": "istanza non attiva: configurazione scritta su disco"}

        change["status"] = "applied"
        change["applied_at"] = _now()
        change["applied_by"] = actor
        change["hot_applied"] = hot_applied
        change["restart_done"] = restart_done
        change["backup_dir"] = backup_dir
        change["verification"] = verification
        # il profilo richiesto diventa quello dichiarato dell'istanza SOLO
        # dopo l'applicazione riuscita: conformità e stato restano coerenti
        if change.get("profile"):
            st = get_store()
            if change["instance"] in st.data["instances"]:
                st.data["instances"][change["instance"]]["profile"] = \
                    change["profile"]
                st.save()
        get_store().save()
        get_store().log_event("info", f"istanza '{change['instance']}': modifica "
                                      f"{cid} applicata (restart={restart_done})")
        _trim_history(change["instance"])
        return change

    except Exception as e:
        # rollback automatico della configurazione su disco
        shutil.copy2(os.path.join(backup_dir, "redis.conf"), inst["conf_path"])
        _sync_default_acl(inst, change["old_text"])
        if running:
            try:
                subprocess.run(["systemctl", "restart",
                                instances._unit_name(change["instance"])],
                               capture_output=True, text=True, check=False)
                instances._wait_ready(inst)
            except Exception:
                pass
        change["status"] = "failed"
        change["error"] = str(e)
        get_store().save()
        get_store().log_event("error", f"istanza '{change['instance']}': "
                                       f"applicazione {cid} fallita e ripristinata: {e}")
        raise RuntimeError(f"applicazione fallita, configurazione ripristinata: {e}")


def rollback_change(cid, allow_restart=True, actor="admin"):
    """Ripristina la configurazione precedente di una modifica applicata.

    A04: anche qui la password ATTIVA viene catturata prima di scrivere il
    disco, così requirepass può tornare al valore precedente a caldo."""
    with lock.locked_store():
        return _rollback_change(cid, allow_restart=allow_restart, actor=actor)


def _rollback_change(cid, allow_restart=True, actor="admin"):
    change = get_change(cid)
    if change["status"] not in ("applied", "failed"):
        raise RuntimeError(f"modifica '{cid}' non applicata: rollback non disponibile")
    inst = instances.get_instance(change["instance"])
    running = instances.status(change["instance"]).get("active") == "active"
    active_pw = None
    if running:
        try:
            active_pw = instances.live_config(change["instance"]).get("requirepass")
        except Exception:
            active_pw = None
    with open(inst["conf_path"], "w") as f:
        f.write(change["old_text"])
    _sync_default_acl(inst, change["old_text"])
    if running:
        applied, failed = _hot_apply(inst, change["new_text"], change["old_text"],
                                     old_password=active_pw)
        if failed or _needs_restart(inst, change["old_text"]):
            subprocess.run(["systemctl", "restart",
                            instances._unit_name(change["instance"])],
                           capture_output=True, text=True, check=True)
            instances._wait_ready(inst)
        if not instances.live_info(change["instance"]):
            raise RuntimeError("rollback eseguito ma istanza non risponde")
    change["status"] = "rolled_back"
    change["rolled_back_at"] = _now()
    change["rolled_back_by"] = actor
    get_store().save()
    get_store().log_event("warning", f"istanza '{change['instance']}': "
                                     f"modifica {cid} annullata (rollback)")
    return change


def _sync_default_acl(inst, conf_text):
    """Mantiene l'utente default ACL coerente con requirepass (disco + store).

    Il file users.acl viene riscritto con l'hash della (nuova) password:
    requirepass e ACL non possono divergere (A04 / compatibilità ACL)."""
    from . import acl as aclmod
    conf = RedisConf(text=conf_text)
    pw = conf.get("requirepass")
    if not pw:
        raise RuntimeError("requirepass obbligatorio: la modifica lo rimuoverebbe "
                           "lasciando l'istanza senza autenticazione amministrativa")
    st = get_store()
    st.data["instances"][inst["name"]]["default_password_hash"] = aclmod.acl_hash(pw)
    st.save()
    aclmod.write_acl_file(inst["name"])


def _hot_apply(inst, old_text, new_text, old_password=None):
    """Applica a caldo le direttive cambiate (CONFIG SET). requirepass per ultima.

    A04: old_password è la password ATTIVA prima della modifica (mai quella
    già scritta su disco). Dopo requirepass, l'ACL default viene riscritto e
    ricaricato con la nuova password, così disco/attivo/ACL restano coerenti."""
    from . import acl as aclmod
    old_conf, new_conf = RedisConf(text=old_text), RedisConf(text=new_text)
    caps = capslib.capabilities_for(inst["version"])
    known = set(caps["directives"].keys()) if caps else set()
    if old_password is None:
        old_password = instances._instance_password(inst)
    pw = old_password or None
    applied, failed = [], []

    def cli_set(name, value, password=None):
        cmd = ["redis-cli", "-p", str(inst["port"])]
        cmd += ["CONFIG", "SET", name, value]
        env = dict(os.environ)
        if password:
            env["REDISCLI_AUTH"] = password
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10)
        ok = r.returncode == 0 and (r.stdout or "").strip() == "OK"
        return ok, (r.stderr + r.stdout).strip()

    pairs = []
    for name in sorted(set(old_conf.names()) | set(new_conf.names())):
        if name not in known or name in ("aclfile",):
            continue
        old_v = old_conf.get(name)
        new_v = new_conf.get(name)
        if old_v == new_v:
            continue
        if new_v is None:  # direttiva rimossa: ripristina default
            new_v = caps["directives"][name].get("default", "")
        meta = caps["directives"][name]
        if not meta.get("hot") or name in validate.RESTART_RECOMMENDED:
            continue
        if name == "requirepass":
            continue  # gestita separatamente (cambia l'autenticazione)
        pairs.append((name, str(new_v)))
    for name, value in pairs:
        ok, err = cli_set(name, value, password=pw)
        if ok:
            applied.append({"name": name, "value": value})
        else:
            failed.append(f"{name}={value}: {err}")

    # requirepass: si applica con la password ATTIVA, poi si riallinea l'ACL
    old_pw = old_conf.get("requirepass")
    new_pw = new_conf.get("requirepass")
    if old_pw != new_pw and new_pw:
        # valore speciale: disabilitare snapshot usa "" (A05)
        ok, err = cli_set("requirepass", str(new_pw), password=pw)
        if ok:
            applied.append({"name": "requirepass", "value": "***"})
            # disco+store già sincronizzati da _sync_default_acl; qui si
            # ricarica l'ACL con la NUOVA password
            aclmod.write_acl_file(inst["name"])
            cmd = ["redis-cli", "-p", str(inst["port"]), "ACL", "LOAD"]
            env = dict(os.environ)
            env["REDISCLI_AUTH"] = str(new_pw)
            r = subprocess.run(cmd, env=env, capture_output=True, text=True,
                               timeout=10)
            if r.returncode != 0:
                failed.append(f"requirepass (ACL LOAD): "
                              f"{r.stderr.strip() or r.stdout.strip()}")
        else:
            failed.append(f"requirepass={err}")
    return applied, failed


def _needs_restart(inst, target_text):
    old_eff = instances.live_config(inst["name"])
    new_conf = RedisConf(text=target_text)
    caps = capslib.capabilities_for(inst["version"])
    known = set(caps["directives"].keys()) if caps else set()
    for name in new_conf.names():
        if name not in known:
            return True
        meta = caps["directives"][name]
        if not meta.get("hot") or name in validate.RESTART_RECOMMENDED:
            new_v = new_conf.get(name)
            if str(new_v) != str(old_eff.get(name)):
                return True
    return False


def history_list(instance_name=None, limit=50):
    """Storico versioni config su disco + modifiche applicate."""
    out = []
    if os.path.isdir(paths.HISTORY_DIR):
        for inst_name in sorted(os.listdir(paths.HISTORY_DIR)):
            if instance_name and inst_name != instance_name:
                continue
            d = os.path.join(paths.HISTORY_DIR, inst_name)
            for entry in sorted(os.listdir(d), reverse=True)[:limit]:
                meta_path = os.path.join(d, entry, "meta.json")
                meta = {}
                if os.path.isfile(meta_path):
                    try:
                        meta = json.load(open(meta_path))
                    except Exception:
                        pass
                out.append({"instance": inst_name, "entry": entry, "meta": meta})
    return out
