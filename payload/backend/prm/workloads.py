"""Integrazione workload PVE: ogni VM/CT autorizzato riceve identità Redis,
ACL individuali, pattern chiave, comandi, limiti e policy di rete.

La GUI non inventa nulla: le VM/CT sono lette dall'API Proxmox (pvesh).
"""
import copy
import json
import subprocess

from . import acl as aclmod
from . import instances
from . import lock
from .storage import get_store

PVESH = "/usr/bin/pvesh"


def pve_resources():
    """Elenco VM/CT dal cluster PVE (API nativa)."""
    if not __import__("os").path.exists(PVESH):
        raise RuntimeError("pvesh non disponibile (non è un nodo Proxmox?)")
    r = subprocess.run([PVESH, "get", "/cluster/resources", "--type", "vm",
                        "--output-format", "json"], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"pvesh fallito: {r.stderr.strip()}")
    return json.loads(r.stdout)


def _guest_ip(node, vtype, vmid):
    """B06: IP configurato della VM/CT da ipconfigN della config PVE."""
    try:
        r = subprocess.run(
            [PVESH, "get", f"/nodes/{node}/{vtype}/{vmid}/config",
             "--output-format", "json"],
            capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return None
        cfg = json.loads(r.stdout)
        for k in sorted(cfg):
            if k.startswith("ipconfig"):
                for part in str(cfg[k]).split(","):
                    if part.startswith("ip="):
                        ip = part.split("=", 1)[1].split("/")[0].strip()
                        if ip:
                            return ip
    except Exception:
        pass
    return None


def _normalize_password(p):
    """Migra eventuali password legacy in chiaro all'hash SHA-256 (S03)."""
    p = p or ""
    if __import__("re").fullmatch(r"[0-9a-f]{64}", p):
        return p
    if p:
        return aclmod.acl_hash(p)
    return None


def list_workloads(enrich_bindings=True):
    """Unisce risorse PVE e binding definiti nel manager."""
    res = pve_resources()
    st = get_store()
    bindings = st.data.get("workloads", {})
    out = []
    for r in res:
        vmid = str(r["vmid"])
        binding = bindings.get(vmid)
        ip = _guest_ip(r["node"], r["type"], vmid) if binding else None
        out.append({
            "vmid": r["vmid"], "type": r["type"], "name": r.get("name"),
            "status": r.get("status"), "node": r.get("node"),
            "ip": ip,
            "binding": binding,
        })
    return out


def get_workload(vmid):
    bindings = get_store().data.get("workloads", {})
    return bindings.get(str(vmid))


def set_workload(vmid, spec):
    """Associa una VM/CT a un'istanza Redis con credenziali e ACL dedicate.

    S03: nello store resta SOLO l'hash SHA-256 della password, mai il valore
    in chiaro; la password in chiaro esiste solo per la durata della chiamata.
    """
    vmid = str(vmid)
    with lock.locked_store() as st:
        return _set_workload(st, vmid, spec)


def _set_workload(st, vmid, spec):
    bindings = st.data.setdefault("workloads", {})
    cur = bindings.get(vmid, {})
    inst_name = spec.get("instance") or cur.get("instance")
    if not inst_name:
        raise RuntimeError("specificare l'istanza Redis di destinazione")
    instances.get_instance(inst_name)  # valida esistenza
    username = spec.get("username") or cur.get("username") or f"w{vmid}"
    # password ACL: la nuova (in chiaro dall'editor) viene hashata; se
    # assente si conserva l'hash esistente (o se ne genera una nuova)
    acl_pw = None
    if spec.get("password"):
        hash_pw = aclmod.acl_hash(spec["password"])
        acl_pw = spec["password"]
    elif cur.get("password"):
        hash_pw = _normalize_password(cur.get("password"))
    else:
        plain = aclmod.gen_password()
        hash_pw = aclmod.acl_hash(plain)
        acl_pw = plain
    binding = {
        "vmid": vmid,
        "instance": inst_name,
        "username": username,
        "password": hash_pw,
        "keys": spec.get("keys", cur.get("keys", [f"app:{vmid}:*"])),
        "channels": spec.get("channels", cur.get("channels", [])),
        "commands": spec.get("commands", cur.get("commands", "+@all -@admin -@dangerous")),
        "comment": spec.get("comment", cur.get("comment", "")),
        "net_policy": spec.get("net_policy", cur.get("net_policy", "allow")),
        "updated": _now(),
    }
    old_binding = copy.deepcopy(bindings.get(vmid))
    inst_record = st.data["instances"][inst_name]
    old_acl_users = copy.deepcopy(inst_record.get("acl_users", []))
    try:
        acl_spec = {
            "name": username, "on": True,
            "keys": binding["keys"], "channels": binding["channels"],
            "commands": binding["commands"], "comment": f"workload {vmid}",
        }
        if acl_pw:
            acl_spec["password"] = acl_pw
        aclmod.upsert_user(inst_name, acl_spec)
        applied = aclmod.apply_acl(inst_name)
    except Exception as e:
        inst_record["acl_users"] = old_acl_users
        st.save()
        try:
            aclmod.write_acl_file(inst_name)
            aclmod.apply_acl(inst_name)
        except Exception:
            pass
        if old_binding is None:
            bindings.pop(vmid, None)
        else:
            bindings[vmid] = old_binding
        st.save()
        raise RuntimeError(f"binding non applicato: {e}")
    bindings[vmid] = binding
    st.save()
    st.log_event("info", f"workload {vmid} associato a '{inst_name}' "
                         f"come utente ACL '{username}'")
    return binding


def unset_workload(vmid):
    vmid = str(vmid)
    with lock.locked_store() as st:
        bindings = st.data.get("workloads", {})
        if vmid not in bindings:
            raise RuntimeError(f"nessun binding per VM/CT {vmid}")
        b = bindings[vmid]
        inst_record = st.data["instances"].get(b["instance"])
        old_acl_users = copy.deepcopy(inst_record.get("acl_users", [])) if inst_record else []
        try:
            aclmod.delete_user(b["instance"], b["username"])
            aclmod.apply_acl(b["instance"])
        except Exception as e:
            if inst_record is not None:
                inst_record["acl_users"] = old_acl_users
                st.save()
                try:
                    aclmod.write_acl_file(b["instance"])
                    aclmod.apply_acl(b["instance"])
                except Exception:
                    pass
            raise RuntimeError(f"binding mantenuto: revoca ACL fallita: {e}")
        bindings.pop(vmid)
        st.save()
        st.log_event("warning", f"workload {vmid} scollegato da '{b['instance']}'")
        return True


def regenerate_workload_acls():
    """Rigenera gli ACL di tutte le istanze dai binding workload correnti."""
    with lock.locked_store() as st:
        bindings = st.data.get("workloads", {})
        per_instance = {}
        for vmid, b in bindings.items():
            per_instance.setdefault(b["instance"], []).append(b)
        results = []
        for inst_name, binds in sorted(per_instance.items()):
            inst = st.data["instances"].get(inst_name)
            if not inst:
                continue
            users = list(inst.get("acl_users", []))
            managed = {b["username"] for b in binds}
            users = [u for u in users if u["name"] not in managed]
            for b in binds:
                users.append({"name": b["username"], "on": True,
                              "password": _normalize_password(b.get("password")),
                              "keys": b["keys"],
                              "channels": b["channels"], "commands": b["commands"],
                              "comment": f"workload {b['vmid']}"})
            inst["acl_users"] = users
            st.save()
            aclmod.write_acl_file(inst_name)
            res = aclmod.apply_acl(inst_name)
            results.append({"instance": inst_name, **res})
        return results


def plan_network_policy():
    """Policy di rete: regole firewall PVE suggerite (VM -> porta istanza).

    Sola pianificazione: nessun effetto sul firewall.
    """
    out = []
    for r in pve_resources():
        vmid = str(r["vmid"])
        b = get_workload(vmid)
        if not b:
            continue
        inst = instances.get_instance(b["instance"])
        rule = {"vmid": r["vmid"], "node": r["node"], "type": r["type"],
                "action": "ACCEPT", "proto": "tcp", "dport": inst["port"],
                "dest": "127.0.0.1" if inst["bind"] == "127.0.0.1"
                else inst["bind"],
                "comment": f"Redis {b['instance']} per workload {vmid}",
                "applied": False}
        out.append(rule)
    return out


def _rule_equivalent(x, rule):
    """Confronto semantico tra una regola firewall PVE e la regola pianificata.

    'proto' assente nella risposta PVE è tollerato (equivalenza wildcard):
    la regola pianificata è comunque TCP verso la porta/destinazione date."""
    x_proto = str(x.get("proto", "")).lower()
    return (str(x.get("dport")) == str(rule["dport"])
            and str(x.get("dest", "")).strip() == str(rule["dest"]).strip()
            and str(x.get("action", "")).upper() == "ACCEPT"
            and x_proto in ("", "tcp"))


def apply_network_policy():
    """Scrive le regole firewall PVE pianificate (con destinazione esplicita).

    A11: idempotente — se una regola equivalente esiste già, viene marcata
    applicata senza crearne una copia (nessun duplicato). Se una regola
    creata non risulta verificabile, viene rimossa (rollback best-effort)."""
    rules = plan_network_policy()
    failures = []
    for rule in rules:
        rule_path = (f"/nodes/{rule['node']}/{rule['type']}/{rule['vmid']}"
                     "/firewall/rules")
        # 1. elenco regole esistenti
        check = subprocess.run([PVESH, "get", rule_path,
                                "--output-format", "json"],
                               capture_output=True, text=True)
        try:
            existing = json.loads(check.stdout) if check.returncode == 0 else []
        except Exception:
            existing = []
        if any(_rule_equivalent(x, rule) for x in existing
               if isinstance(x, dict)):
            # già presente: nessun duplicato
            rule["applied"] = True
            continue
        # 2. creazione
        r = subprocess.run([PVESH, "create", rule_path,
                            "--action", "ACCEPT", "--proto", "tcp",
                            "--dport", str(rule["dport"]),
                            "--dest", rule["dest"],
                            "--comment", rule["comment"]],
                           capture_output=True, text=True)
        if r.returncode != 0:
            rule["applied"] = False
            rule["error"] = r.stderr.strip() or r.stdout.strip() or "pvesh create fallito"
            failures.append(rule)
            continue
        # 3. verifica della regola appena creata
        check = subprocess.run([PVESH, "get", rule_path,
                                "--output-format", "json"],
                               capture_output=True, text=True)
        try:
            after = json.loads(check.stdout) if check.returncode == 0 else []
        except Exception:
            after = []
        matches = [x for x in after if isinstance(x, dict)
                   and _rule_equivalent(x, rule)]
        rule["applied"] = bool(matches)
        if not rule["applied"]:
            rule["error"] = "regola non trovata dopo la creazione"
            # rollback: rimuove la regola appena creata (best-effort)
            try:
                for x in matches or [c for c in after if isinstance(c, dict)
                                     and str(c.get("comment", "")) == rule["comment"]
                                     and str(c.get("action", "")).upper() == "ACCEPT"
                                     and str(c.get("dport")) == str(rule["dport"])]:
                    if x.get("pos") is not None:
                        subprocess.run([PVESH, "delete",
                                        f"{rule_path}/{x['pos']}"],
                                       capture_output=True, text=True)
            except Exception:
                pass
            failures.append(rule)
    if failures:
        raise RuntimeError("applicazione firewall parziale o fallita: " +
                           "; ".join(f"{f['vmid']}: {f.get('error', 'errore')}"
                                     for f in failures))
    return rules


def _now():
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%S")
