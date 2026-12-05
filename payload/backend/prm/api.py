"""API REST di pve-redis-manager (FastAPI).

La GUI è un client puro: ogni funzionalità amministrativa è qui, versionata
sotto /api/v1. L'API è esposta SOLO su 127.0.0.1:8443 e raggiungibile dalla
WebUI PVE tramite il proxy autenticato PVE::API2::Redis su /api2/json/redis.
"""
import hashlib
import hmac
import os
import shutil
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import acl as aclmod
from . import auth as authmod
from . import backup as backupmod
from . import caps as capslib
from . import change as changemod
from . import directives as D
from . import fwstatus as fwmod
from . import health as healthmod
from . import instances as instmod
from . import lock
from . import metrics as metricsmod
from . import paths
from . import profiles as profmod
from . import secrets as secretmod
from . import updates as updmod
from . import validate
from . import workloads as wlmod
from .redisconf import RedisConf, normalize_redis_value
from .storage import get_store

@asynccontextmanager
async def lifespan(_app):
    metricsmod.start_collector()
    # ricrea le directory /run delle istanze dopo il wipe al riavvio del
    # nodo e rigenera /etc/tmpfiles.d/pve-redis.conf (allineato allo store)
    instmod.sync_tmpfiles()
    yield


app = FastAPI(title="pve-redis-manager", version="1.3.0",
              description="Gestione nativa istanze Redis su Proxmox VE",
              docs_url=None, redoc_url=None, openapi_url=None,
              lifespan=lifespan)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def err(exc: RuntimeError, code=400):
    # F-001/F-011: nessun segreto (né direttiva mascherata) nei messaggi
    return JSONResponse(status_code=code,
                        content={"error": secretmod.redact_text(str(exc))})


def _mask_secrets(obj):
    """Oscura le password nelle risposte API (mai in chiaro verso la UI)."""
    return secretmod.redact(obj)


def _check_ident(instance, entry=None):
    """S05: validazione rigorosa degli identificativi usati nei percorsi."""
    import re
    if not re.match(r'^[a-z][a-z0-9-]{1,30}$', instance or ''):
        raise RuntimeError("nome istanza non valido")
    if entry is not None and not re.match(r'^[A-Za-z0-9._-]{1,80}$',
                                          entry or ''):
        raise RuntimeError("identificativo history non valido")


def _proxy_sign(secret, request, user, is_admin):
    """F-007: firma HMAC-SHA256 del proxy interno.

    Il messaggio firmato lega metodo, percorso API, identità utente e ruolo:
    nessuno di questi può essere alterato in transito senza invalidare la
    firma. Formato IDENTICO al proxy Perl (PVE::API2::Redis):
    HMAC(secret, '<METODO>|<path>/api/v1/...|<user>|<1|0>')."""
    method = request.method.upper() if getattr(request, "method", None) \
        else "GET"
    path = getattr(getattr(request, "url", None), "path", "") or ""
    msg = f"{method}|{path}|{user}|{'1' if is_admin else '0'}"
    return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()


def require_auth(authorization: str = Header(default=None),
                 request: Request = None):
    # Proxy interno di pveproxy: autenticato con segreto condiviso + firma
    # HMAC + identità e privilegi REALI dell'utente PVE (Sys.Modify => admin,
    # altrimenti viewer). Il ruolo non viene mai attribuito d'ufficio.
    if request is not None:
        token = request.headers.get("x-prm-token", "")
        user = request.headers.get("x-prm-user", "")
        sign = request.headers.get("x-prm-sign", "")
        secret = paths.proxy_secret()
        if token and secret and hmac.compare_digest(token, secret):
            # F-007: il proxy interno è accettato SOLO da connessioni
            # loopback (il manager ascolta già solo su 127.0.0.1: questa è
            # una verifica esplicita del peer, non del bind)
            client = getattr(request, "client", None)
            client_host = client.host if client is not None else ""
            if client_host not in ("127.0.0.1", "::1"):
                from fastapi import HTTPException
                raise HTTPException(status_code=401,
                                    detail="proxy consentito solo da loopback")
            is_admin = request.headers.get("x-prm-admin", "0") == "1"
            # F-007: la firma HMAC deve corrispondere a identità e ruolo:
            # senza firma valida il proxy NON è autenticato
            expect = _proxy_sign(secret, request, user, is_admin)
            if not sign or not hmac.compare_digest(sign, expect):
                from fastapi import HTTPException
                raise HTTPException(
                    status_code=401,
                    detail="firma del proxy mancante o non valida")
            return {"token": "", "username": user or "pve-proxy",
                    "role": "admin" if is_admin else "viewer",
                    "auth": "pve-proxy"}
    if not authorization:
        from fastapi import HTTPException
        raise HTTPException(status_code=401, detail="autenticazione richiesta")
    principal = authmod.authenticate(authorization)
    if not principal:
        from fastapi import HTTPException
        raise HTTPException(status_code=401, detail="token non valido o scaduto")
    return principal


def require_admin(p=Depends(require_auth)):
    """Le mutazioni richiedono il ruolo admin (Sys.Modify in PVE)."""
    if p["role"] != "admin":
        from fastapi import HTTPException
        raise HTTPException(status_code=403,
                            detail="privilegi insufficienti (Sys.Modify)")
    return p




def config_view(name):
    inst = instmod.get_instance(name)
    with open(inst["conf_path"]) as f:
        disk_text = f.read()
    disk_conf = RedisConf(text=disk_text)
    caps = capslib.capabilities_for(inst["version"])
    known = set(caps["directives"].keys()) if caps else set()

    active = None
    if instmod.status(name).get("active") == "active":
        try:
            active = instmod.live_config(name)
        except Exception:
            active = None

    directives = []
    for e in disk_conf.entries:
        if e.kind != "directive":
            continue
        meta = caps["directives"].get(e.name) if caps else None
        # F-001: i valori segreti sono redatti PRIMA della serializzazione;
        # il campo 'secret' permette alla GUI di mostrare "configurata"
        is_secret = secretmod.is_secret_directive(e.name)
        directives.append({
            "name": e.name,
            "value": secretmod.masked_value(' '.join(e.args)) if is_secret
                     else ' '.join(e.args),
            "line": e.line_no,
            "known": e.name in known,
            "secret": is_secret,
            "section": meta.get("section", "Custom") if meta else "Custom",
            "type": meta.get("type", "string") if meta else "string",
            "enum": meta.get("enum") if meta else None,
            "description": meta.get("description") if meta else None,
            "hot": (meta.get("hot", False) and not meta.get("restart_recommended"))
                   if meta else False,
            "requires_restart": meta.get("restart_recommended", True) if meta else True,
            "default": meta.get("default") if meta else None,
            "deprecated": bool(meta.get("migration")) if meta else False,
            "migration": meta.get("migration") if meta else None,
            "active_value": (secretmod.masked_value((active or {}).get(e.name))
                              if is_secret
                              else (active or {}).get(e.name) if active else None),
        })

    sections = {}
    for d in directives:
        sections.setdefault(d["section"], []).append(d)

    comparison = {}
    if active:
        active_conf = RedisConf(text="\n".join(
            f"{k} {v}" for k, v in active.items()))
        # A07: 'only_active' include SOLO direttive il cui valore attivo
        # differisce dal default della versione (un valore di default
        # presente solo a runtime NON è drift); le direttive sconosciute
        # restano segnalate perché non catalogabili.
        only_active = []
        for k in active:
            if disk_conf.has(k):
                continue
            meta = caps["directives"].get(k) if caps else None
            if meta is None:
                only_active.append(k)
                continue
            default = meta.get("default")
            if normalize_redis_value(k, active[k]) != normalize_redis_value(k, default):
                only_active.append(k)
        comparison["active_vs_disk"] = {
            "only_active": only_active,
            "different": [{"name": k, "active": v, "disk": disk_conf.get(k),
                            "normalized_active": normalize_redis_value(k, v),
                            "normalized_disk": normalize_redis_value(k, disk_conf.get(k))}
                          for k, v in active.items()
                          if disk_conf.has(k)
                          and normalize_redis_value(k, disk_conf.get(k))
                          != normalize_redis_value(k, v)],
        }

    return {
        "instance": name, "version": inst["version"], "running": bool(active),
        "disk_text": secretmod.redact_text(disk_text),
        "directives": directives, "sections": sections,
        "active": secretmod.redact(active),
        "comparison": comparison,
        "caps": {"version": caps["redis_version"] if caps else None,
                 "directives": len(known),
                 "generated_at": caps.get("generated_at") if caps else None},
        "known_names": sorted(known) if caps else [],
    }


class LoginBody(BaseModel):
    username: str | None = None
    password: str | None = None
    pve_token: str | None = None


class InstanceSpec(BaseModel):
    name: str
    binary: str | None = None
    port: int | None = None
    bind: str | None = None
    guest_bind: str | None = None
    resources: dict | None = None
    description: str | None = ""
    apply_profile: str | None = None
    start: bool = True
    enable: bool = True


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
@app.post("/api/v1/auth/login")
def login(body: LoginBody):
    if body.pve_token:
        principal = authmod.verify_pve_token(body.pve_token)
        if principal:
            return principal
        return err(RuntimeError("token PVE non valido"), 401)
    if body.username and body.password:
        principal = authmod.login_local(body.username, body.password)
        if principal:
            return principal
        return err(RuntimeError("credenziali non valide"), 401)
    return err(RuntimeError("fornire utente/password o pve_token"))


@app.post("/api/v1/auth/pve-sso")
def pve_sso(request: Request):
    """SSO: accetta il ticket di sessione PVE (cookie PVEAuthCookie)."""
    ticket = None
    for part in request.headers.get("cookie", "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == "PVEAuthCookie":
            ticket = v
            break
    if not ticket:
        return err(RuntimeError("ticket di sessione PVE assente"), 401)
    principal = authmod.login_pve_ticket(ticket)
    if not principal:
        return err(RuntimeError("ticket PVE non valido o scaduto"), 401)
    return principal


@app.get("/api/v1/auth/check")
def auth_check(p=Depends(require_auth)):
    return {"authenticated": True, "username": p["username"], "role": p["role"],
            "auth": p["auth"]}


@app.get("/api/v1/auth/users")
def list_users(p=Depends(require_auth)):
    return authmod.list_local_users()


@app.post("/api/v1/auth/users")
def add_user(body: dict, p=Depends(require_admin)):
    try:
        return authmod.add_local_user(body.get("username", ""),
                                      body.get("password", ""),
                                      body.get("role", "admin"))
    except RuntimeError as e:
        return err(e)


@app.delete("/api/v1/auth/users/{username}")
def del_user(username: str, p=Depends(require_admin)):
    try:
        return authmod.remove_local_user(username)
    except RuntimeError as e:
        return err(e)


@app.put("/api/v1/auth/users/{username}/password")
def set_password(username: str, body: dict, p=Depends(require_admin)):
    try:
        authmod.set_local_password(username, body.get("password", ""))
        return {"ok": True}
    except RuntimeError as e:
        return err(e)


# ---------------------------------------------------------------------------
# Sistema / capacità
# ---------------------------------------------------------------------------
@app.get("/api/v1/system/info")
def system_info(p=Depends(require_auth)):
    import platform, time
    st = get_store()
    binaries = capslib.find_binaries()
    reports = capslib.list_reports()
    return {
        "manager_version": _manager_version(),
        "node": platform.node(),
        "python": platform.python_version(),
        "pve": _pve_version(),
        "redis_binaries": binaries,
        "capability_reports": reports,
        "instances": len(st.data["instances"]),
        "profiles": len(st.data["profiles"]),
        "workloads": len(st.data["workloads"]),
        "server_time": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


def _pve_version():
    try:
        import subprocess
        r = subprocess.run(["pvesh", "get", "/version", "--output-format", "json"],
                           capture_output=True, text=True, timeout=10)
        import json
        return json.loads(r.stdout)
    except Exception:
        return None


def _manager_version():
    p = os.path.join(paths.PRM_HOME, "VERSION")
    try:
        with open(p) as f:
            return f.read().strip() or "1.0.0"
    except OSError:
        return "1.0.0"


@app.get("/api/v1/capabilities")
def capabilities(p=Depends(require_auth)):
    return {"binaries": capslib.find_binaries(), "reports": capslib.list_reports()}


@app.post("/api/v1/capabilities/refresh")
def capabilities_refresh(body: dict | None = None, p=Depends(require_admin)):
    binary = (body or {}).get("binary")
    try:
        if binary:
            report = capslib.calibrate(binary)
        else:
            report = None
            for path, info in capslib.find_binaries().items():
                try:
                    report = capslib.calibrate(path)
                    break
                except Exception:
                    continue
        if not report:
            return err(RuntimeError("nessun binario redis-server calibrabile"))
        get_store().log_event("info", f"report capacità rigenerato per "
                                      f"Redis {report['redis_version']}")
        return report
    except Exception as e:
        return err(RuntimeError(f"calibrazione fallita: {e}"))


@app.get("/api/v1/capabilities/{version}")
def capability(version: str, p=Depends(require_auth)):
    caps = capslib.capabilities_for(version)
    if not caps:
        return err(RuntimeError(f"report capacità per Redis {version} non trovato"), 404)
    return caps


@app.get("/api/v1/directives/catalog")
def directive_catalog(p=Depends(require_auth)):
    return D.save_overlay()


# ---------------------------------------------------------------------------
# Istanze
# ---------------------------------------------------------------------------
@app.get("/api/v1/instances")
def instances_list(p=Depends(require_auth)):
    # B04: payload minimo verso la UI (niente percorsi di sistema né ACL)
    _PUBLIC = ("name", "port", "bind", "guest_bind", "version",
               "description", "enabled", "profile")
    out = []
    for name, i in instmod.list_instances().items():
        s = instmod.status(name)
        out.append({k: i.get(k) for k in _PUBLIC} |
                   {"status": s["active"], "live": s["info"]})
    return out


@app.post("/api/v1/instances")
def instance_create(spec: InstanceSpec, p=Depends(require_admin)):
    try:
        inst = instmod.create_instance(
            spec.model_dump(exclude_none=True),
            start=spec.start, enable=spec.enable,
            apply_profile=spec.apply_profile)
        return inst
    except RuntimeError as e:
        return err(e)


@app.get("/api/v1/instances/{name}")
def instance_get(name: str, p=Depends(require_auth)):
    try:
        i = instmod.get_instance(name)
        _PUBLIC = ("name", "port", "bind", "guest_bind", "version", "binary",
                   "description", "enabled", "profile")
        return {k: i.get(k) for k in _PUBLIC} | \
               {"status": instmod.status(name)["active"],
                "live": instmod.status(name)["info"]}
    except RuntimeError as e:
        return err(e, 404)


@app.put("/api/v1/instances/{name}")
def instance_update(name: str, body: dict, p=Depends(require_admin)):
    try:
        return instmod.update_instance(name, body)
    except RuntimeError as e:
        return err(e)


@app.delete("/api/v1/instances/{name}")
def instance_delete(name: str, keep_data: bool = False,
                   p=Depends(require_admin)):
    try:
        return instmod.delete_instance(name, keep_data=keep_data)
    except RuntimeError as e:
        return err(e)


# NOTA: nessuna rotta POST wildcard {name}/{action}: oscurerebbe le rotte
# specifiche /clone, /backups, /auth/migrate (matching in ordine di
# registrazione). Ogni azione ha la propria rotta esplicita.
for _action in ("start", "stop", "restart", "enable", "disable"):
    @app.post(f"/api/v1/instances/{{name}}/{_action}")
    def _instance_action(name: str, p=Depends(require_admin),
                         _action=_action):
        try:
            return instmod.control(name, _action)
        except RuntimeError as e:
            return err(e)


@app.get("/api/v1/instances/{name}/status")
def instance_status(name: str, p=Depends(require_auth)):
    try:
        return instmod.status(name)
    except RuntimeError as e:
        return err(e, 404)


@app.get("/api/v1/instances/{name}/logs")
def instance_logs(name: str, lines: int = 200, p=Depends(require_auth)):
    try:
        return {"logs": instmod.journal(name, lines)}
    except RuntimeError as e:
        return err(e, 404)


@app.get("/api/v1/instances/{name}/connections")
def instance_connections(name: str, p=Depends(require_auth)):
    """Connessioni per utente ACL + rifiuti/errori globali."""
    try:
        return instmod.connections(name)
    except RuntimeError as e:
        return err(e, 404)


@app.get("/api/v1/instances/{name}/acl/log")
def instance_acl_log(name: str, count: int = 20, p=Depends(require_auth)):
    """Ultime violazioni ACL (ACL LOG)."""
    try:
        return aclmod.acl_log(name, count)
    except RuntimeError as e:
        return err(e, 404)


@app.post("/api/v1/instances/{name}/clone")
def instance_clone(name: str, body: dict, p=Depends(require_admin)):
    try:
        return instmod.clone_instance(name, body.get("new_name", ""),
                                      copy_data=bool(body.get("copy_data")))
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/instances/{name}/auth/migrate")
def instance_auth_migrate(name: str, body: dict | None = None,
                          p=Depends(require_admin)):
    """P0: applica autenticazione obbligatoria (default mai nopass)."""
    try:
        return instmod.ensure_instance_auth(name,
                                            new_password=(body or {}).get("password"))
    except RuntimeError as e:
        return err(e)


# ---------------------------------------------------------------------------
# Configurazione (Standard / Advanced / Expert)
# ---------------------------------------------------------------------------
@app.get("/api/v1/instances/{name}/config")
def instance_config(name: str, p=Depends(require_auth)):
    try:
        return config_view(name)
    except RuntimeError as e:
        return err(e, 404)


@app.get("/api/v1/instances/{name}/config/active")
def instance_config_active(name: str, p=Depends(require_auth)):
    try:
        # F-001: requirepass/masterauth mai in chiaro nelle risposte
        return secretmod.redact(instmod.live_config(name))
    except RuntimeError as e:
        return err(e)


@app.put("/api/v1/instances/{name}/config")
def instance_config_set(name: str, body: dict, p=Depends(require_admin)):
    """body: {directives: {nome: valore}, comment} -> crea modifica in staging."""
    try:
        instmod.get_instance(name)
        staged = changemod.stage_config(name, body, actor=p["username"],
                                        comment=body.get("comment", ""))
        return secretmod.redact(staged)
    except RuntimeError as e:
        return err(e)


@app.put("/api/v1/instances/{name}/config/raw")
def instance_config_raw(name: str, body: dict, p=Depends(require_admin)):
    """body: {text, comment} -> modifica completa del file in staging."""
    try:
        instmod.get_instance(name)
        staged = changemod.stage_config(name, {"text": body.get("text", "")},
                                        actor=p["username"],
                                        comment=body.get("comment", ""))
        return secretmod.redact(staged)
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/instances/{name}/config/validate")
def instance_config_validate(name: str, body: dict, p=Depends(require_auth)):
    """body: {text?, directives?, boot_test?} -> validazione senza modifiche.

    F-006: il boot test avvia un processo redis-server temporaneo: è
    un'operazione PRIVILEGIATA riservata agli amministratori. Un utente di
    sola lettura (Sys.Audit) può validare la sintassi ma mai far avviare
    processi: il gate avviene nel backend (403 per ruoli non admin), con il
    proxy che resta permissivo sulla rotta (difesa in profondità)."""
    if body.get("boot_test") and p["role"] != "admin":
        from fastapi import HTTPException
        raise HTTPException(status_code=403,
                            detail="boot_test richiede privilegi Sys.Modify")
    try:
        inst = instmod.get_instance(name)
        if "directives" in body:
            with open(inst["conf_path"]) as f:
                conf = RedisConf(text=f.read())
            for k, v in body["directives"].items():
                conf.set(k, v)
            text = conf.text()
        else:
            text = body.get("text", "")
        res = validate.validate_conf(text, version=inst["version"],
                                     boot_test=bool(body.get("boot_test")),
                                     binary=inst["binary"])
        # 'conf' contiene ConfEntry (__slots__) non serializzabile da
        # FastAPI: escluso dalla risposta.
        res.pop("conf", None)
        return res
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/instances/{name}/config/diff")
def instance_config_diff(name: str, body: dict, p=Depends(require_auth)):
    """Confronto tra configurazione attuale (disco/attiva) e testo proposto."""
    try:
        inst = instmod.get_instance(name)
        with open(inst["conf_path"]) as f:
            disk = f.read()
        target = body.get("text", "")
        from .diff import structured_diff, unified_diff
        a, b = RedisConf(text=disk), RedisConf(text=target)
        return secretmod.redact({
            "structured": structured_diff(a, b),
            "unified": unified_diff(disk, target,
                                    a_label="attuale (disco)",
                                    b_label="proposta"),
        })
    except RuntimeError as e:
        return err(e, 404)


# ---------------------------------------------------------------------------
# ACL
# ---------------------------------------------------------------------------
@app.get("/api/v1/instances/{name}/acl")
def acl_list(name: str, p=Depends(require_auth)):
    try:
        # il contenuto del file ACL non viene esposto (contiene credenziali)
        return {"users": _mask_secrets(aclmod.list_users(name))}
    except RuntimeError as e:
        return err(e, 404)


@app.put("/api/v1/instances/{name}/acl/users/{username}")
def acl_upsert(name: str, username: str, body: dict, p=Depends(require_admin)):
    try:
        body["name"] = username
        user = aclmod.upsert_user(name, body)
        aclmod.apply_acl(name)
        return _mask_secrets(user)
    except RuntimeError as e:
        return err(e)


@app.delete("/api/v1/instances/{name}/acl/users/{username}")
def acl_delete(name: str, username: str, p=Depends(require_admin)):
    try:
        aclmod.delete_user(name, username)
        aclmod.apply_acl(name)
        return {"ok": True}
    except RuntimeError as e:
        return err(e)


@app.get("/api/v1/instances/{name}/acl/effective")
def acl_effective(name: str, p=Depends(require_auth)):
    try:
        return aclmod.effective_users(name)
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/instances/{name}/acl/apply")
def acl_apply(name: str, p=Depends(require_admin)):
    try:
        return aclmod.apply_acl(name)
    except RuntimeError as e:
        return err(e)


# ---------------------------------------------------------------------------
# Profili
# ---------------------------------------------------------------------------
@app.get("/api/v1/profiles")
def profiles_list(p=Depends(require_auth)):
    # F-001: i profili possono contenere direttive segrete (requirepass)
    return secretmod.redact(profmod.list_profiles())


@app.post("/api/v1/profiles")
def profile_create(body: dict, p=Depends(require_admin)):
    try:
        return secretmod.redact(profmod.create_profile(body))
    except RuntimeError as e:
        return err(e)


# NOTA: /profiles/compare DEVE precedere /profiles/{pid}, altrimenti
# FastAPI lo cattura come pid="compare" (shadowing di rotta).
@app.get("/api/v1/profiles/compare")
def profile_compare(a: str, b: str, p=Depends(require_auth)):
    try:
        return secretmod.redact(profmod.compare_profiles(a, b))
    except RuntimeError as e:
        return err(e)


@app.get("/api/v1/profiles/{pid}")
def profile_get(pid: str, p=Depends(require_auth)):
    try:
        return secretmod.redact(profmod.get_profile(pid))
    except RuntimeError as e:
        return err(e, 404)


@app.put("/api/v1/profiles/{pid}")
def profile_update(pid: str, body: dict, p=Depends(require_admin)):
    try:
        return secretmod.redact(profmod.update_profile(pid, body))
    except RuntimeError as e:
        return err(e)


@app.delete("/api/v1/profiles/{pid}")
def profile_delete(pid: str, p=Depends(require_admin)):
    try:
        return profmod.delete_profile(pid)
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/profiles/{pid}/duplicate")
def profile_duplicate(pid: str, body: dict | None = None,
                     p=Depends(require_admin)):
    try:
        return secretmod.redact(profmod.duplicate_profile(
            pid, (body or {}).get("name")))
    except RuntimeError as e:
        return err(e)


@app.get("/api/v1/profiles/{pid}/export")
def profile_export(pid: str, p=Depends(require_auth)):
    try:
        return {"profile": secretmod.redact_text(profmod.export_profile(pid))}
    except RuntimeError as e:
        return err(e, 404)


@app.post("/api/v1/profiles/import")
def profile_import(body: dict, p=Depends(require_admin)):
    try:
        return secretmod.redact(profmod.import_profile(body.get("profile", "")))
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/profiles/{pid}/apply-preview")
def profile_apply_preview(pid: str, body: dict, p=Depends(require_auth)):
    """Anteprima applicazione profilo: conflitti e diff, nessuna modifica."""
    try:
        return secretmod.redact(profmod.apply_profile(
            body.get("instance", ""), pid, mode=body.get("mode", "conflict")))
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/instances/{name}/profiles/apply")
def profile_apply(name: str, body: dict, p=Depends(require_admin)):
    """Applica un profilo creando una modifica in staging (ciclo controllato)."""
    try:
        pid = body.get("profile", "")
        preview = profmod.apply_profile(name, pid,
                                        mode=body.get("mode", "conflict"))
        staged = changemod.stage_config(name, {"text": preview["new_text"]},
                                        actor=p["username"],
                                        comment=f"applicazione profilo "
                                                f"{pid} "
                                                f"(mode={body.get('mode')})",
                                        profile=pid)
        return secretmod.redact(staged)
    except RuntimeError as e:
        return err(e)


# ---------------------------------------------------------------------------
# Persistenza: conformità profilo, salute RDB/AOF/fsync, latenza
# ---------------------------------------------------------------------------
@app.get("/api/v1/instances/{name}/persistence")
def instance_persistence(name: str, p=Depends(require_auth)):
    """Conformità profilo + salute persistenza + stato firewall workload."""
    try:
        instmod.get_instance(name)
        return {
            "conformance": profmod.check_profile_conformance(name),
            "health": healthmod.check(name),
            "firewall": fwmod.security_state(
                fwmod.vmids_for_instance(name)),
        }
    except RuntimeError as e:
        return err(e, 404)


@app.get("/api/v1/instances/{name}/latency")
def instance_latency(name: str, p=Depends(require_auth)):
    """Percentili di latenza (LATENCY HISTOGRAM) dell'istanza."""
    try:
        return instmod.latency_histogram(name)
    except RuntimeError as e:
        return err(e, 404)


@app.get("/api/v1/persistence/alerts")
def persistence_alerts(p=Depends(require_auth)):
    """Ultimi allarmi di persistenza registrati dal collettore metriche."""
    return {"alerts": metricsmod.list_alerts()}


# ---------------------------------------------------------------------------
# Stato di enforcement del firewall (fail-closed)
# ---------------------------------------------------------------------------
@app.get("/api/v1/firewall/status")
def firewall_status(vmids: str | None = None, p=Depends(require_auth)):
    """Stato firewall del nodo; con vmids (es. '1300,1301') verifica anche
    la presenza delle regole per-guest nel ruleset effettivo."""
    ids = []
    if vmids:
        try:
            ids = [int(x) for x in vmids.split(",") if x.strip()]
        except ValueError:
            return err(RuntimeError("vmids deve essere una lista di interi"))
    return fwmod.status(ids)


# ---------------------------------------------------------------------------
# Policy backup automatici (systemd timer per istanza)
# ---------------------------------------------------------------------------
@app.get("/api/v1/instances/{name}/backup-policy")
def backup_policy_get(name: str, p=Depends(require_auth)):
    try:
        return backupmod.get_backup_policy(name)
    except RuntimeError as e:
        return err(e, 404)


@app.put("/api/v1/instances/{name}/backup-policy")
def backup_policy_set(name: str, body: dict, p=Depends(require_admin)):
    try:
        return backupmod.set_backup_policy(name, body)
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/instances/{name}/backup-policy/run")
def backup_policy_run(name: str, p=Depends(require_admin)):
    """Esegue subito il backup secondo la policy configurata."""
    try:
        return backupmod.run_backup_once(name, comment="manual (policy)")
    except RuntimeError as e:
        return err(e)


# ---------------------------------------------------------------------------
# Workload PVE
# ---------------------------------------------------------------------------
@app.get("/api/v1/workloads")
def workloads_list(p=Depends(require_auth)):
    try:
        return _mask_secrets(wlmod.list_workloads())
    except RuntimeError as e:
        return err(e)


@app.put("/api/v1/workloads/{vmid}")
def workload_set(vmid: str, body: dict, p=Depends(require_admin)):
    try:
        return wlmod.set_workload(vmid, body)
    except RuntimeError as e:
        return err(e)


@app.delete("/api/v1/workloads/{vmid}")
def workload_unset(vmid: str, p=Depends(require_admin)):
    try:
        return wlmod.unset_workload(vmid)
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/workloads/regenerate")
def workload_regenerate(p=Depends(require_admin)):
    try:
        return wlmod.regenerate_workload_acls()
    except RuntimeError as e:
        return err(e)


@app.get("/api/v1/workloads/network-policy")
def workload_network(p=Depends(require_auth)):
    """B07: solo pianificazione (GET idempotente, nessun effetto), con lo
    stato di enforcement effettivo (fail-closed)."""
    try:
        plan = wlmod.plan_network_policy()
        ids = []
        for e in plan:
            try:
                ids.append(int(e["vmid"]))
            except (KeyError, TypeError, ValueError):
                continue
        security = fwmod.security_state(ids)
        for e in plan:
            e.update({k: security[k] for k in
                      ("firewall_status", "enforced", "secure",
                       "reason", "checked_at")})
        return {"plan": plan, "firewall": security}
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/workloads/network-policy/apply")
def workload_network_apply(p=Depends(require_admin)):
    """Applica le regole firewall PVE pianificate per i workload collegati."""
    try:
        return wlmod.apply_network_policy()
    except RuntimeError as e:
        return err(e)


@app.get("/api/v1/workloads/permissions")
def workloads_permissions(p=Depends(require_auth)):
    """Preset di permessi least-privilege disponibili (rw/ro/pubsub/custom)."""
    return {"presets": wlmod.PERMS_PRESETS,
            "default": wlmod.PERMS_DEFAULT}


@app.get("/api/v1/workloads/{vmid}")
def workload_get(vmid: str, p=Depends(require_auth)):
    try:
        return wlmod.workload_status(vmid)
    except RuntimeError as e:
        return err(e, 404)


@app.post("/api/v1/workloads/{vmid}/revoke")
def workload_revoke(vmid: str, p=Depends(require_admin)):
    """Revoca immediata (utente ACL spento a caldo, binding conservato)."""
    try:
        return wlmod.revoke_workload(vmid)
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/workloads/{vmid}/restore")
def workload_restore(vmid: str, p=Depends(require_admin)):
    try:
        return wlmod.restore_workload(vmid)
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/workloads/{vmid}/rotate")
def workload_rotate(vmid: str, p=Depends(require_admin)):
    try:
        return wlmod.rotate_workload_password(vmid)
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/workloads/{vmid}/check")
def workload_check(vmid: str, timeout: int = 4,
                   p=Depends(require_auth)):
    """Test TCP reale dal workload verso l'endpoint Redis (non solo config)."""
    try:
        return wlmod.check_connectivity(vmid, timeout=timeout)
    except RuntimeError as e:
        return err(e)


# ---------------------------------------------------------------------------
# Modifiche / change management
# ---------------------------------------------------------------------------
@app.get("/api/v1/changes")
def changes_list(instance: str | None = None, p=Depends(require_auth)):
    return changemod.list_changes(instance)


@app.get("/api/v1/changes/{cid}")
def change_get(cid: str, p=Depends(require_auth)):
    try:
        change = changemod.get_change(cid)
        # F-001: i testi/diff storici possono contenere requirepass: redatti
        return secretmod.redact(change)
    except RuntimeError as e:
        return err(e, 404)


@app.post("/api/v1/changes/{cid}/apply")
def change_apply(cid: str, body: dict | None = None, p=Depends(require_admin)):
    try:
        return changemod.apply_change(cid,
                                      allow_restart=bool((body or {}).get("allow_restart")),
                                      actor=p["username"])
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/changes/{cid}/rollback")
def change_rollback(cid: str, p=Depends(require_admin)):
    try:
        return changemod.rollback_change(cid, actor=p["username"])
    except RuntimeError as e:
        return err(e)


@app.delete("/api/v1/changes/{cid}")
def change_drop(cid: str, p=Depends(require_admin)):
    with lock.locked_store() as st:
        ch = st.data.get("changes", {}).get(cid)
        if not ch:
            return err(RuntimeError("modifica non trovata"), 404)
        if ch["status"] != "staged":
            return err(RuntimeError("solo le modifiche in staging possono essere eliminate"))
        del st.data["changes"][cid]
        st.save()
        return {"ok": True}


@app.get("/api/v1/history")
def history(instance: str | None = None, p=Depends(require_auth)):
    return changemod.history_list(instance)


@app.get("/api/v1/history/{instance}/{entry}/config")
def history_config(instance: str, entry: str, p=Depends(require_auth)):
    try:
        _check_ident(instance, entry)
        pth = os.path.join(paths.HISTORY_DIR, instance, entry, "redis.conf")
        if not os.path.isfile(pth):
            return err(RuntimeError("voce di history non trovata"), 404)
        with open(pth) as f:
            # F-001: il file storico può contenere requirepass: redatto
            # SOLO nella risposta (il file resta integro per il rollback)
            return {"instance": instance, "entry": entry,
                    "text": secretmod.redact_text(f.read())}
    except RuntimeError as e:
        return err(e, 400)


@app.post("/api/v1/history/{instance}/{entry}/restore")
def history_restore(instance: str, entry: str, body: dict | None = None,
                    p=Depends(require_admin)):
    """Ripristina una versione precedente della configurazione (con staging)."""
    try:
        _check_ident(instance, entry)
        pth = os.path.join(paths.HISTORY_DIR, instance, entry, "redis.conf")
        if not os.path.isfile(pth):
            return err(RuntimeError("voce di history non trovata"), 404)
        with open(pth) as f:
            text = f.read()
        staged = changemod.stage_config(instance, {"text": text},
                                        actor=p["username"],
                                        comment=f"ripristino history {entry}")
        return secretmod.redact(staged)
    except RuntimeError as e:
        return err(e, 400)


# ---------------------------------------------------------------------------
# Backup e restore dedicati Redis (RDB/AOF/config/ACL)
# ---------------------------------------------------------------------------
@app.get("/api/v1/instances/{name}/backups")
def backups_list(name: str, p=Depends(require_auth)):
    try:
        instmod.get_instance(name)
        return backupmod.list_backups(name)
    except RuntimeError as e:
        return err(e, 404)


@app.post("/api/v1/instances/{name}/backups")
def backup_create(name: str, body: dict | None = None,
                  p=Depends(require_admin)):
    try:
        return backupmod.create_backup(name,
                                       mode=(body or {}).get("mode", "full"),
                                       comment=(body or {}).get("comment", ""))
    except RuntimeError as e:
        return err(e)


@app.get("/api/v1/instances/{name}/backups/{bid}")
def backup_get(name: str, bid: str, p=Depends(require_auth)):
    try:
        _check_ident(name, bid)
        return backupmod.verify_backup(name, bid)
    except RuntimeError as e:
        return err(e, 404)


@app.get("/api/v1/instances/{name}/backups/{bid}/preview")
def backup_preview(name: str, bid: str, target: str | None = None,
                   p=Depends(require_auth)):
    try:
        _check_ident(name, bid)
        return backupmod.preview_restore(name, bid, target=target)
    except RuntimeError as e:
        return err(e, 404)


@app.post("/api/v1/instances/{name}/backups/{bid}/restore")
def backup_restore(name: str, bid: str, body: dict | None = None,
                   p=Depends(require_admin)):
    """Ripristino controllato: richiede conferma esplicita (confirm=true)."""
    try:
        _check_ident(name, bid)
        return backupmod.restore_backup(name, bid,
                                        target=(body or {}).get("target"),
                                        confirm=bool((body or {}).get("confirm")),
                                        allow_empty=bool((body or {}).get("allow_empty")))
    except RuntimeError as e:
        return err(e)


@app.post("/api/v1/instances/{name}/backups/{bid}/repair")
def backup_repair(name: str, bid: str, body: dict | None = None,
                  p=Depends(require_admin)):
    """Riparazione AOF esplicita (mai sul file originale, copia isolata)."""
    try:
        _check_ident(name, bid)
        return backupmod.repair_backup(name, bid,
                                       confirm=bool((body or {}).get("confirm")))
    except RuntimeError as e:
        return err(e)


@app.delete("/api/v1/instances/{name}/backups/{bid}")
def backup_delete(name: str, bid: str, p=Depends(require_admin)):
    try:
        _check_ident(name, bid)
        return backupmod.delete_backup(name, bid)
    except RuntimeError as e:
        return err(e, 404)


# ---------------------------------------------------------------------------
# Impostazioni / eventi
# ---------------------------------------------------------------------------
@app.get("/api/v1/settings")
def settings_get(p=Depends(require_auth)):
    st = get_store()
    s = dict(st.data["settings"])
    s.pop("secret", None)
    # chiavi legacy della vecchia GUI standalone: non più operative
    for legacy in ("port", "bind", "default_binary"):
        s.pop(legacy, None)
    return s


@app.put("/api/v1/settings")
def settings_set(body: dict, p=Depends(require_admin)):
    with lock.locked_store() as st:
        for k, v in body.items():
            if k in st.data["settings"] and k not in ("port", "bind",
                                                       "default_binary"):
                if k == "pve_host":
                    # F-016: la validazione dei token PVE avviene SOLO
                    # contro l'API locale del nodo: host esterni sono un
                    # vettore di esfiltrazione delle credenziali
                    if str(v) not in ("127.0.0.1", "localhost", "::1"):
                        return err(RuntimeError(
                            "pve_host deve essere l'API locale del nodo "
                            "(127.0.0.1/localhost/::1)"))
                if k == "pve_port":
                    try:
                        iv = int(v)
                        if iv < 1 or iv > 65535:
                            raise ValueError
                    except (TypeError, ValueError):
                        return err(RuntimeError(
                            "pve_port deve essere un intero 1-65535"))
                if k in ("history_keep", "backup_keep"):
                    try:
                        iv = int(v)
                        if iv < 1 or iv > 5000:
                            raise ValueError
                    except (TypeError, ValueError):
                        return err(RuntimeError(f"{k} deve essere un intero 1-5000"))
                st.data["settings"][k] = v
        st.save()
        st.log_event("warning", f"impostazioni aggiornate da {p['username']}")
        return dict(st.data["settings"])


@app.get("/api/v1/events")
def events(limit: int = 100, p=Depends(require_auth)):
    st = get_store()
    return list(reversed(st.data.get("logs", [])[-limit:]))


# ---------------------------------------------------------------------------
# Metriche (grafici della WebUI nativa)
# ---------------------------------------------------------------------------
@app.get("/api/v1/metrics/overview")
def metrics_overview(p=Depends(require_auth)):
    series = metricsmod.overview()
    out = []
    for m in series:
        try:
            s = instmod.status(m["name"])
            m["status"] = s["active"]
            m["info"] = s.get("info")
        except Exception:
            m["status"] = "unknown"
        out.append(m)
    return {"series": out}


@app.get("/api/v1/metrics/{name}")
def metrics_series(name: str, timeframe: str = "hour",
                   p=Depends(require_auth)):
    return metricsmod.query(name, timeframe)


# ---------------------------------------------------------------------------
# Aggiornamenti (stato apt del pacchetto redis-server)
# ---------------------------------------------------------------------------
@app.get("/api/v1/updates/redis")
def updates_redis(p=Depends(require_auth)):
    return updmod.redis_status()


@app.get("/")
def root(p=Depends(require_auth)):
    return {"service": "pve-redis-manager", "api": "/api/v1"}
