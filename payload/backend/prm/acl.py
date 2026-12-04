"""Gestione ACL Redis per istanza: utenti, pattern, selettori, applicazione a caldo.

Il manager è sorgente di verità: genera il file users.acl dell'istanza e lo
applica con ACL LOAD (modifica a caldo, senza riavvio).
"""
import hashlib
import os
import secrets
import subprocess

from . import instances
from .redisconf import RedisConf
from .storage import get_store


def acl_hash(password):
    return hashlib.sha256(password.encode()).hexdigest()


def gen_password():
    return secrets.token_hex(16)


def list_users(name):
    inst = instances.get_instance(name)
    st = get_store()
    return list(st.data["instances"][name].get("acl_users", []))


def get_user(name, username):
    for u in list_users(name):
        if u["name"] == username:
            return u
    raise RuntimeError(f"utente ACL '{username}' non trovato nell'istanza '{name}'")


def _store_users(inst, users):
    st = get_store()
    inst["acl_users"] = users
    st.save()


def upsert_user(name, spec):
    """Crea o aggiorna un utente ACL. spec: name, on, password/nopass,
    keys[], channels[], commands, selectors[], comment.

    S03: la password non viene MAI memorizzata in chiaro: nello store resta
    solo l'hash SHA-256 esadecimale, lo stesso che viene scritto nel file
    users.acl (accettato anche da Redis 8, verificato empiricamente)."""
    inst = instances.get_instance(name)
    username = spec["name"].strip()
    if not username or any(c in username for c in " \t"):
        raise RuntimeError("nome utente ACL non valido")
    users = list_users(name)
    cur = next((u for u in users if u["name"] == username), None)
    if cur is None:
        cur = {"name": username, "created": _now()}
        users.append(cur)
    for k in ("on", "nopass", "keys", "channels", "commands", "selectors", "comment"):
        if k in spec:
            cur[k] = spec[k]
    if spec.get("password") is not None and spec["password"] != "":
        cur["password"] = acl_hash(spec["password"])
        cur["nopass"] = False
    if spec.get("nopass"):
        cur["password"] = None
    _store_users(inst, users)
    get_store().log_event("info", f"istanza '{name}': utente ACL '{username}' aggiornato")
    return cur


def delete_user(name, username):
    inst = instances.get_instance(name)
    users = [u for u in list_users(name) if u["name"] != username]
    _store_users(inst, users)
    get_store().log_event("warning", f"istanza '{name}': utente ACL '{username}' rimosso")
    return True


def render_acl(inst, users=None):
    """Genera il contenuto del file users.acl.

    Nota: il parser ACL di Redis non accetta commenti nel file esterno.
    Le password sono sempre hash SHA-256 esadecimali (mai in chiaro)."""
    users = users if users is not None else list_users(inst["name"])
    major = int(str(inst.get("version", "8")).split(".")[0])
    lines = ["user default on nopass ~* &* +@all"]
    for u in users:
        lines.append(render_user_line(u, major))
    return "\n".join(lines) + "\n"


def render_user_line(u, major=8):
    parts = ["user", u["name"], "reset"]
    parts.append("on" if u.get("on", True) else "off")
    if u.get("nopass") or not u.get("password"):
        parts.append("nopass")
    else:
        pw = u["password"]
        # migrazione: eventuali password legacy in chiaro diventano hash
        if not __import__("re").fullmatch(r"[0-9a-f]{64}", pw):
            pw = acl_hash(pw)
        # hash SHA-256 nello store (S03). Redis 8: prefisso '#' (verificato
        # empiricamente con ACL LOAD e avvio); Redis <8: '>' + hash.
        parts.append(("#" if major >= 8 else ">") + pw)
    for k in u.get("keys", []):
        if k:
            parts.append("~" + k)
    for c in u.get("channels", []):
        if c:
            parts.append("&" + c)
    cmds = u.get("commands") or "+@all"
    for tok in cmds.split():
        if tok:
            parts.append(tok)
    for sel in u.get("selectors", []):
        grp = ["("]
        for k in sel.get("keys", []):
            if k:
                grp.append("~" + k)
        for c in sel.get("channels", []):
            if c:
                grp.append("&" + c)
        for tok in (sel.get("commands") or "+@all").split():
            if tok:
                grp.append(tok)
        grp.append(")")
        parts.append("".join(grp))
    return " ".join(parts)


def write_acl_file(name):
    inst = instances.get_instance(name)
    text = render_acl(inst)
    with open(inst["acl_path"], "w") as f:
        f.write(text)
    return text


def apply_acl(name):
    """Scrive users.acl e applica a caldo con ACL LOAD sull'istanza attiva."""
    inst = instances.get_instance(name)
    write_acl_file(name)
    if instances.status(name).get("active") != "active":
        get_store().log_event("info", f"istanza '{name}': ACL scritti su disco "
                                      f"(istanza non attiva)")
        return {"applied": "file_only"}
    pw = instances._instance_password(inst)
    cmd = ["redis-cli", "-p", str(inst["port"])]
    env = dict(os.environ)
    if pw:
        env["REDISCLI_AUTH"] = pw  # S04: mai password negli argv
    r = subprocess.run(cmd + ["ACL", "LOAD"], env=env,
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        raise RuntimeError(f"ACL LOAD fallito: {r.stderr.strip() or r.stdout.strip()}")
    get_store().log_event("info", f"istanza '{name}': ACL applicati a caldo (ACL LOAD)")
    return {"applied": "live"}


def effective_users(name):
    """Utenti ACL effettivi sull'istanza attiva (ACL LIST)."""
    inst = instances.get_instance(name)
    pw = instances._instance_password(inst)
    cmd = ["redis-cli", "-p", str(inst["port"])]
    env = dict(os.environ)
    if pw:
        env["REDISCLI_AUTH"] = pw  # S04
    r = subprocess.run(cmd + ["ACL", "LIST"], env=env,
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        return []
    out = []
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            out.append({"name": parts[1],
                        "status": parts[2] if len(parts) > 2 else "on",
                        "raw": line})
    return out


def _now():
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%S")
