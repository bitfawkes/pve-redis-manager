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

# Preset di permessi least-privilege (sostituiscono '+@all -@admin'):
# ogni workload autorizzato ha SOLO i comandi necessari, mai @admin/@dangerous.
# NOTA: niente '-@slow': in Redis 8 SET/GET risultano in @slow e verrebbero
# negati; i comandi lenti/pericolosi sono negati esplicitamente.
PERMS_PRESETS = {
    "rw": "+@read +@write +ping +echo +select -@admin -@dangerous "
          "-flushall -flushdb -keys -scan -save -bgsave -bgrewriteaof "
          "-lastsave -shutdown -config -debug -monitor -client -command "
          "-latency -slowlog -object -sort -wait -acl -script",
    "ro": "+@read +ping +echo +select -@admin -@dangerous "
          "-keys -scan -monitor -client -command -config -acl -latency "
          "-slowlog -object -sort -wait -script -debug",
    "pubsub": "+ping +echo +subscribe +psubscribe +unsubscribe +punsubscribe "
              "+publish +pubsub +quit",
}
PERMS_DEFAULT = "rw"


def resolve_perms(spec):
    """Determina la stringa comandi ACL da spec (perms preset o commands)."""
    perms = spec.get("perms")
    commands = spec.get("commands")
    if perms == "custom":
        perms = None
    if perms in PERMS_PRESETS:
        return PERMS_PRESETS[perms]
    if perms not in (None, ""):
        raise RuntimeError(
            f"perms '{perms}' non valido (rw|ro|pubsub|custom)")
    if commands is None:
        return PERMS_PRESETS[PERMS_DEFAULT]
    return _validate_commands(commands)


def _validate_commands(commands):
    """Solo token ACL ammessi: +cmd/-cmd/+@cat/-@cat (mai stringhe arbitrarie)."""
    import re as _re
    tokens = str(commands or "").split()
    if not tokens:
        raise RuntimeError("commands vuoto: specificare un preset o dei comandi")
    for tok in tokens:
        if not _re.fullmatch(r"[+-]@?[a-z][a-z0-9-]*", tok, _re.I):
            raise RuntimeError(f"token ACL non valido: '{tok}'")
    return " ".join(tokens)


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
    # least-privilege: preset perms (rw/ro/pubsub/custom) o commands validati;
    # il default per i NUOVI workload è 'rw' (mai più '+@all -@admin').
    # I binding legacy senza perms mantengono i propri comandi finché
    # l'amministratore non specifica esplicitamente perms o commands.
    if "perms" in spec or "commands" in spec:
        commands = resolve_perms(spec)
        perms = spec.get("perms", "custom")
    elif not cur.get("commands"):
        commands = resolve_perms({})
        perms = PERMS_DEFAULT
    else:
        commands = cur["commands"]
        perms = cur.get("perms", "custom")
    binding = {
        "vmid": vmid,
        "instance": inst_name,
        "username": username,
        "password": hash_pw,
        "keys": spec.get("keys", cur.get("keys", [f"app:{vmid}:*"])),
        "channels": spec.get("channels", cur.get("channels", [])),
        "commands": commands,
        "perms": perms,
        "comment": spec.get("comment", cur.get("comment", "")),
        "net_policy": spec.get("net_policy", cur.get("net_policy", "allow")),
        "revoked": cur.get("revoked", False),
        "updated": _now(),
    }
    old_binding = copy.deepcopy(bindings.get(vmid))
    inst_record = st.data["instances"][inst_name]
    old_acl_users = copy.deepcopy(inst_record.get("acl_users", []))
    try:
        acl_spec = {
            "name": username, "on": not binding["revoked"],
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


def revoke_workload(vmid):
    """Revoca immediata: utente ACL spento a caldo, binding conservato.

    La connessione/identità del workload smette di funzionare subito
    (ACL LOAD), senza cancellare credenziali e binding (ripristinabili)."""
    vmid = str(vmid)
    with lock.locked_store() as st:
        b = st.data.get("workloads", {}).get(vmid)
        if not b:
            raise RuntimeError(f"nessun binding per VM/CT {vmid}")
        inst = st.data["instances"].get(b["instance"])
        if not inst:
            raise RuntimeError(f"istanza '{b['instance']}' non trovata")
        for u in inst.get("acl_users", []):
            if u["name"] == b["username"]:
                u["on"] = False
                break
        b["revoked"] = True
        st.save()
        aclmod.write_acl_file(b["instance"])
        res = aclmod.apply_acl(b["instance"])
        st.log_event("warning", f"workload {vmid} REVOCATO (utente "
                                f"'{b['username']}' spento su "
                                f"'{b['instance']}')")
        return {"revoked": True, "vmid": vmid, "username": b["username"],
                "applied": res}


def restore_workload(vmid):
    """Ripristina un workload revocato (utente ACL riacceso a caldo)."""
    vmid = str(vmid)
    with lock.locked_store() as st:
        b = st.data.get("workloads", {}).get(vmid)
        if not b:
            raise RuntimeError(f"nessun binding per VM/CT {vmid}")
        inst = st.data["instances"].get(b["instance"])
        if not inst:
            raise RuntimeError(f"istanza '{b['instance']}' non trovata")
        for u in inst.get("acl_users", []):
            if u["name"] == b["username"]:
                u["on"] = True
                break
        b["revoked"] = False
        st.save()
        aclmod.write_acl_file(b["instance"])
        res = aclmod.apply_acl(b["instance"])
        st.log_event("info", f"workload {vmid} ripristinato")
        return {"restored": True, "vmid": vmid, "applied": res}


def rotate_workload_password(vmid):
    """Genera una nuova password ACL per il workload e la applica a caldo."""
    vmid = str(vmid)
    with lock.locked_store() as st:
        b = st.data.get("workloads", {}).get(vmid)
        if not b:
            raise RuntimeError(f"nessun binding per VM/CT {vmid}")
        inst = st.data["instances"].get(b["instance"])
        if not inst:
            raise RuntimeError(f"istanza '{b['instance']}' non trovata")
        plain = aclmod.gen_password()
        for u in inst.get("acl_users", []):
            if u["name"] == b["username"]:
                u["password"] = aclmod.acl_hash(plain)
                u["nopass"] = False
                break
        b["password"] = aclmod.acl_hash(plain)
        st.save()
        aclmod.write_acl_file(b["instance"])
        res = aclmod.apply_acl(b["instance"])
        st.log_event("warning", f"workload {vmid}: password ruotata")
        # la password in chiaro esiste solo per questa risposta
        return {"rotated": True, "vmid": vmid, "username": b["username"],
                "password": plain, "applied": res}


def workload_status(vmid):
    """Stato completo del workload: binding, ACL effettivi, connessioni,
    stato di enforcement del firewall (fail-closed)."""
    from . import fwstatus
    vmid = str(vmid)
    with lock.locked_store() as st:
        b = st.data.get("workloads", {}).get(vmid)
        if not b:
            raise RuntimeError(f"nessun binding per VM/CT {vmid}")
        inst = st.data["instances"].get(b["instance"])
        if not inst:
            raise RuntimeError(f"istanza '{b['instance']}' non trovata")
        endpoint = instances.guest_endpoint(inst)
        conns = {}
        try:
            conns = instances.connections(b["instance"])
        except Exception:
            conns = {}
        security = fwstatus.security_state([vmid])
        return {
            "vmid": vmid, "username": b["username"],
            "instance": b["instance"], "revoked": b.get("revoked", False),
            "perms": b.get("perms", "custom"),
            "keys": b.get("keys", []), "channels": b.get("channels", []),
            "commands": b.get("commands"),
            "net_policy": b.get("net_policy"),
            "endpoint": {"host": endpoint[0], "port": endpoint[1]},
            "connections": conns.get("by_user", {}).get(b["username"], 0),
            "instance_connections": conns.get("total"),
            "rejected_connections": conns.get("rejected_connections"),
            "updated": b.get("updated"),
            **security,
        }


def check_connectivity(vmid, timeout=4):
    # Test TCP REALE verso l'endpoint Redis dal workload stesso.
    # Fail-closed: la risposta include sempre lo stato del firewall; se il
    # firewall e BLOCKED (o l'enforcement non e dimostrabile) secure e False
    # anche quando il TCP risponde, cosi una connessione raggiungibile
    # grazie a un firewall NON applicato non viene mai dichiarata protetta.
    from . import fwstatus
    vmid = str(vmid)
    st = get_store()
    b = st.data.get("workloads", {}).get(vmid)
    if not b:
        raise RuntimeError(f"nessun binding per VM/CT {vmid}")
    inst = st.data["instances"].get(b["instance"])
    if not inst:
        raise RuntimeError(f"istanza '{b['instance']}' non trovata")
    host, port = instances.guest_endpoint(inst)
    if not host:
        raise RuntimeError(f"istanza '{b['instance']}': nessun bind guest "
                           f"(guest_bind assente e bind loopback)")
    security = fwstatus.security_state([int(vmid)])
    if b.get("revoked"):
        return {"reachable": False, "method": "skipped",
                "detail": "workload revocato (ACL off)", **security}
    for res in pve_resources():
        if str(res.get("vmid")) == vmid:
            rtype, node = res["type"], res["node"]
            break
    else:
        raise RuntimeError(f"VM/CT {vmid} non trovata nel cluster")
    check = (f"timeout {int(timeout)} bash -c '"
             f"exec 3<>/dev/tcp/{host}/{port}' 2>/dev/null")
    if rtype == "lxc":
        r = subprocess.run(["pct", "exec", vmid, "--", "bash", "-c",
                            f"timeout {int(timeout)} bash -c "
                            f"\"exec 3<>/dev/tcp/{host}/{port}\" 2>/dev/null"],
                           capture_output=True, text=True, timeout=timeout + 10)
        result = {"reachable": r.returncode == 0, "method": "pct exec",
                  "host": host, "port": port,
                  "detail": (r.stderr or "").strip()[-200:] or None}
        return {**result, **security}
    # QEMU: richiede qemu-guest-agent
    r = subprocess.run(
        ["qm", "guest", "exec", vmid, "--", "bash", "-c", check],
        capture_output=True, text=True, timeout=timeout + 15)
    if r.returncode != 0:
        return {"reachable": None, "method": "qm guest exec",
                "detail": "guest agent non disponibile nella VM",
                "host": host, "port": port, **security}
    import json as _json
    try:
        data = _json.loads(r.stdout)
        exited = data.get("exited") or (data.get("exitcode", 0) == 0)
        return {"reachable": bool(exited), "method": "qm guest exec",
                "host": host, "port": port,
                "detail": (data.get("err-data") or "").strip()[-200:] or None,
                **security}
    except Exception:
        return {"reachable": None, "method": "qm guest exec",
                "detail": "risposta guest exec non interpretabile",
                "host": host, "port": port, **security}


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
    # Policy di rete: regole firewall PVE pianificate per ogni workload.
    # Due regole per guest: output ACCEPT tcp dport <porta> dest <guest_bind>
    # e input ACCEPT tcp sport <porta> source <guest_bind>.
    # Destinazione = endpoint guest reale (mai 127.0.0.1).
    # Sola pianificazione: nessun effetto finche non viene applicata.
    out = []
    for r in pve_resources():
        vmid = str(r["vmid"])
        b = get_workload(vmid)
        if not b:
            continue
        inst = instances.get_instance(b["instance"])
        host, port = instances.guest_endpoint(inst)
        if not host:
            host = inst["bind"]
        out.append({
            "vmid": r["vmid"], "node": r["node"], "type": r["type"],
            "name": r.get("name"),
            "host": host, "port": int(port),
            "instance": b["instance"], "username": b["username"],
            "revoked": b.get("revoked", False),
            "rules": [
                {"type": "out", "action": "ACCEPT", "proto": "tcp",
                 "dport": int(port), "dest": host, "direction": "out",
                 "comment": f"Redis {b['instance']} per workload {vmid} (out)"},
                {"type": "in", "action": "ACCEPT", "proto": "tcp",
                 "sport": int(port), "source": host, "direction": "in",
                 "comment": f"Redis {b['instance']} per workload {vmid} (in)"},
            ],
            "applied": False,
        })
    return out


def _fw_enabled(node, rtype, vmid):
    # Firewall PVE abilitato per la risorsa? (pvesh, sola lettura)
    r = subprocess.run(
        [PVESH, "get", f"/nodes/{node}/{rtype}/{vmid}/firewall/options",
         "--output-format", "json"],
        capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        return None
    try:
        return int(json.loads(r.stdout).get("enable", 0)) == 1
    except Exception:
        return None


def _rule_equivalent(x, rule):
    # Equivalenza semantica di una regola firewall PVE: proto assente tollerato
    # (wildcard); type (in/out) richiesto dall'API e confrontato se presente.
    x_proto = str(x.get("proto", "")).lower()
    dport = str(x.get("dport")) == str(rule.get("dport"))
    sport = str(x.get("sport")) == str(rule.get("sport"))
    dest = str(x.get("dest", "")).strip() == str(rule.get("dest", "")).strip()
    src = str(x.get("source", "")).strip() == str(rule.get("source", "")).strip()
    typ = (not rule.get("type") or x.get("type") == rule["type"])
    return (str(x.get("action", "")).upper() == "ACCEPT"
            and x_proto in ("", "tcp")
            and dport and sport and dest and src and typ)


def apply_network_policy():
    # Regole firewall PVE pianificate (in+out, dest guest_bind) applicate.
    # Solo risorse con firewall abilitato; idempotente; verifica post-creazione.
    plan = plan_network_policy()
    failures = []
    for entry in plan:
        if entry.get("revoked"):
            entry["applied"] = False
            entry["reason"] = "workload revocato"
            continue
        # compatibilità: entry flat (vecchio formato) normalizzata in rules
        rules = entry.get("rules")
        if not rules and entry.get("dport"):
            rules = [{"type": "out", "action": "ACCEPT", "proto": "tcp",
                      "dport": entry["dport"], "dest": entry.get("dest"),
                      "comment": entry.get("comment", ""),
                      "direction": "out"}]
        if not rules:
            entry["applied"] = False
            entry["reason"] = "nessuna regola pianificata"
            continue
        enabled = _fw_enabled(entry["node"], entry["type"], entry["vmid"])
        if not enabled:
            entry["applied"] = False
            entry["reason"] = "firewall PVE disabilitato sulla risorsa"
            continue
        rule_path = (f"/nodes/{entry['node']}/{entry['type']}/{entry['vmid']}"
                     "/firewall/rules")
        check = subprocess.run([PVESH, "get", rule_path,
                                "--output-format", "json"],
                               capture_output=True, text=True)
        try:
            existing = json.loads(check.stdout) if check.returncode == 0 else []
        except Exception:
            existing = []
        ok_all = True
        for rule in rules:
            if any(_rule_equivalent(x, rule) for x in existing
                   if isinstance(x, dict)):
                continue
            args = ["--action", "ACCEPT", "--proto", "tcp",
                    "--type", rule["type"],
                    "--comment", rule["comment"]]
            if "dport" in rule:
                args += ["--dport", str(rule["dport"]), "--dest", rule["dest"]]
            else:
                args += ["--sport", str(rule["sport"]),
                         "--source", rule["source"]]
            r = subprocess.run([PVESH, "create", rule_path] + args,
                               capture_output=True, text=True)
            if r.returncode != 0:
                entry.setdefault("errors", []).append(
                    f"{rule['direction']}: {r.stderr.strip() or r.stdout.strip()}")
                ok_all = False
                continue
            # verifica della regola appena creata
            check = subprocess.run([PVESH, "get", rule_path,
                                    "--output-format", "json"],
                                   capture_output=True, text=True)
            try:
                after = json.loads(check.stdout) if check.returncode == 0 else []
            except Exception:
                after = []
            if not any(_rule_equivalent(x, rule) for x in after
                       if isinstance(x, dict)):
                entry.setdefault("errors", []).append(
                    f"{rule['direction']}: regola non verificabile dopo la creazione")
                ok_all = False
        entry["configured"] = ok_all
        entry["applied"] = ok_all
        if not ok_all:
            failures.append(entry)

    # FAIL-CLOSED: "applied" (accettata da pvesh) NON significa "enforced".
    # Si interroga il ruleset effettivo e si aggiorna enforced/secure.
    # Il ricontrollo non deve MAI far perdere l'esito dell'applicazione:
    # qualunque errore viene trattato come enforcement non dimostrato.
    from . import fwstatus
    applied_ids = []
    for e in plan:
        if e.get("applied"):
            try:
                applied_ids.append(int(e["vmid"]))
            except (KeyError, TypeError, ValueError):
                pass
    try:
        checked = fwstatus.security_state(applied_ids) if applied_ids else {
            "firewall_status": fwstatus.BLOCKED, "configured": True,
            "enforced": False, "secure": False,
            "reason": "nessuna regola applicata da verificare",
            "checked_at": _now()}
    except Exception as exc:      # mai dichiarare enforced su errore
        checked = {"firewall_status": fwstatus.BLOCKED, "configured": True,
                   "enforced": False, "secure": False,
                   "reason": f"verifica enforcement fallita: {exc}",
                   "checked_at": _now()}
    for entry in plan:
        entry["firewall_status"] = checked["firewall_status"]
        entry["enforced"] = bool(entry.get("applied") and
                                  checked["enforced"] and
                                  checked["secure"])
        entry["secure"] = bool(entry["enforced"])
        if entry.get("applied") and not entry["enforced"]:
            entry["reason"] = ("regole accettate da PVE ma non applicate/"
                               "verificate nel ruleset: "
                               + (checked.get("reason") or ""))
    if failures:
        raise RuntimeError("applicazione firewall parziale o fallita: " +
                           "; ".join(f"{f['vmid']}: {f.get('errors', '?')}"
                                     for f in failures))
    return plan


def _now():
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%S")
