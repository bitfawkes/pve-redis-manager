"""Autenticazione: utenti locali (PBKDF2) con JWT HS256 e token API Proxmox.

Nessuna dipendenza esterna: JWT implementato con hashlib/hmac della stdlib.
I token PVE vengono validati interrogando l'API locale di Proxmox.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import ssl
import time
import urllib.parse
import urllib.request

from . import lock
from . import paths
from .storage import get_store

JWT_TTL = 12 * 3600  # 12 ore


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def get_secret():
    paths.ensure_dirs()
    if not os.path.isfile(paths.SECRET_KEY):
        with open(paths.SECRET_KEY, "wb") as f:
            f.write(secrets.token_bytes(32))
        os.chmod(paths.SECRET_KEY, 0o600)
    with open(paths.SECRET_KEY, "rb") as f:
        return f.read()


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------
def make_jwt(username, role):
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    payload = {"sub": username, "role": role, "iat": now, "exp": now + JWT_TTL}
    body = _b64u(json.dumps(header).encode()) + "." + _b64u(json.dumps(payload).encode())
    sig = hmac.new(get_secret(), body.encode(), hashlib.sha256).digest()
    return body + "." + _b64u(sig)


def verify_jwt(token):
    try:
        head_b64, payload_b64, sig_b64 = token.split(".")
        body = (head_b64 + "." + payload_b64).encode()
        expect = hmac.new(get_secret(), body, hashlib.sha256).digest()
        if not hmac.compare_digest(expect, _unb64u(sig_b64)):
            return None
        payload = json.loads(_unb64u(payload_b64))
        if payload.get("exp", 0) < time.time():
            return None
        return payload
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Utenti locali
# ---------------------------------------------------------------------------
def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000)
    return f"pbkdf2$120000${salt}${dk.hex()}"


def verify_password(password, stored):
    try:
        _, iters, salt, hexdk = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(iters))
        return hmac.compare_digest(dk.hex(), hexdk)
    except Exception:
        return False


def add_local_user(username, password, role="admin"):
    with lock.locked_store() as st:
        if username in st.data["users"]:
            raise RuntimeError(f"utente '{username}' già esistente")
        st.data["users"][username] = {
            "password_hash": hash_password(password), "role": role,
            "created": time.strftime("%Y-%m-%dT%H:%M:%S")}
        st.save()
        st.log_event("warning", f"utente locale '{username}' creato (ruolo {role})")
        return {"username": username, "role": role}


def remove_local_user(username):
    with lock.locked_store() as st:
        if username not in st.data["users"]:
            raise RuntimeError(f"utente '{username}' non trovato")
        del st.data["users"][username]
        st.save()


def set_local_password(username, password):
    with lock.locked_store() as st:
        if username not in st.data["users"]:
            raise RuntimeError(f"utente '{username}' non trovato")
        st.data["users"][username]["password_hash"] = hash_password(password)
        st.save()


def list_local_users():
    st = get_store()
    return [{"username": u, "role": d.get("role"), "created": d.get("created")}
            for u, d in st.data["users"].items()]


def login_local(username, password):
    st = get_store()
    u = st.data["users"].get(username)
    if not u or not verify_password(password, u["password_hash"]):
        return None
    return {"token": make_jwt(username, u.get("role", "admin")),
            "username": username, "role": u.get("role", "admin"),
            "auth": "local"}


# ---------------------------------------------------------------------------
# Token API Proxmox
# ---------------------------------------------------------------------------
def verify_pve_token(token, settings=None):
    """Valida un token API PVE (PVEAPIToken=user@realm!tokenid=secret)
    interrogando l'API locale di Proxmox con le stesse credenziali."""
    st = get_store()
    s = settings or st.data.get("settings", {})
    host, port = s.get("pve_host", "127.0.0.1"), s.get("pve_port", 8006)
    if not token.startswith("PVEAPIToken="):
        return None
    try:
        credential = token[len("PVEAPIToken="):]
        userid_token, _secret = credential.rsplit("=", 1)
        username = userid_token.split("!", 1)[0]
    except Exception:
        return None
    if not username or "@" not in username:
        return None

    perms_url = f"https://{host}:{port}/api2/json/access/permissions"
    req = urllib.request.Request(perms_url, headers={"Authorization": token})
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            if resp.status == 200:
                data = json.loads(resp.read())
                perms = data.get("data")
                if not isinstance(perms, dict):
                    return None
                # Modello PVE nativo: il ruolo è derivato SOLO dai permessi
                # reali sul percorso radice '/'. Il proxy PVE (PVE::API2::Redis)
                # impone esattamente Sys.Modify/Sys.Audit su '/': un utente con
                # permessi solo su altri percorsi non deve ottenere privilegi
                # diretti sul manager (coerenza API/proxy, NEW-013).
                root_perms = perms.get("/", {})
                is_audit = root_perms.get("Sys.Audit") == 1
                is_modify = root_perms.get("Sys.Modify") == 1
                if not is_audit and not is_modify:
                    return None
                return {"token": "", "username": username,
                        "role": "admin" if is_modify else "viewer",
                        "auth": "pve-token",
                        "proxmox": {"authenticated": True,
                                    "Sys.Audit": is_audit,
                                    "Sys.Modify": is_modify}}
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# SSO: ticket di sessione PVE (PVEAuthCookie)
# ---------------------------------------------------------------------------
def verify_pve_ticket(ticket):
    """Valida il ticket di sessione PVE interrogando l'API locale.

    I cookie sono per-host (non per-porta): il browser invia PVEAuthCookie
    anche al manager su porta 8443 dello stesso host, quindi l'accesso dalla
    WebUI PVE è automatico (SSO) senza condividere credenziali.

    Nota: da PVE 9 /access/permissions non restituisce più il campo
    'username'; l'utente viene estratto dal ticket stesso (formato
    'PVE:<userid>:<csrf>:<...>:<sig>', URL-encoded) e il ticket viene
    considerato valido solo se l'API risponde 200 con i permessi."""
    userid = None
    try:
        raw = urllib.parse.unquote(ticket)
        parts = raw.split(":")
        if len(parts) >= 2 and parts[0] == "PVE" and "@" in parts[1]:
            userid = parts[1]
    except Exception:
        pass
    if not userid:
        return None
    st = get_store()
    s = st.data.get("settings", {})
    host, port = s.get("pve_host", "127.0.0.1"), s.get("pve_port", 8006)
    url = f"https://{host}:{port}/api2/json/access/permissions"
    req = urllib.request.Request(url,
                                 headers={"Cookie": f"PVEAuthCookie={ticket}"})
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            if resp.status == 200:
                data = json.loads(resp.read())
                if data.get("data") is not None:
                    return userid
    except Exception:
        pass
    return None


def login_pve_ticket(ticket):
    """Converte un ticket di sessione PVE valido in una sessione manager."""
    username = verify_pve_ticket(ticket)
    if not username:
        return None
    st = get_store()
    s = st.data.get("settings", {})
    host, port = s.get("pve_host", "127.0.0.1"), s.get("pve_port", 8006)
    url = f"https://{host}:{port}/api2/json/access/permissions"
    req = urllib.request.Request(url, headers={"Cookie": f"PVEAuthCookie={ticket}"})
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    role = "viewer"
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            if resp.status == 200:
                data = json.loads(resp.read()).get("data")
                root_perms = data.get("/", {}) if isinstance(data, dict) else {}
                if root_perms.get("Sys.Modify") == 1:
                    role = "admin"
                elif root_perms.get("Sys.Audit") != 1:
                    return None
    except Exception:
        return None
    return {"token": make_jwt(username, role), "username": username,
            "role": role, "auth": "pve-ticket"}


def authenticate(authorization):
    """Header Authorization: 'Bearer <jwt>' oppure 'PVEAPIToken=...'."""
    if not authorization:
        return None
    if authorization.startswith("Bearer "):
        payload = verify_jwt(authorization[7:].strip())
        if payload:
            return {"token": authorization[7:].strip(),
                    "username": payload["sub"], "role": payload.get("role", "admin"),
                    "auth": "local"}
        return None
    if authorization.startswith("PVEAPIToken="):
        return verify_pve_token(authorization)
    return None
