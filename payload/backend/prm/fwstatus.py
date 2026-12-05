"""Stato di ENFORCEMENT del firewall PVE (fail-closed).

Scopo: distinguere in modo affidabile (e dimostrabile) tre stati:

- **CONFIGURED**: le regole sono configurate (file .fw / API PVE), ma non
  abbiamo prova che siano *effettivamente* applicate nel kernel;
- **ENFORCED**: le regole sono applicate e verificate nel ruleset effettivo
  e non ci sono errori di applicazione del backend;
- **BLOCKED**: il firewall non funziona o l'enforcement non è dimostrabile
  (servizio fermo/in errore, errore recente di `iptables-restore`, moduli
  del kernel in esecuzione mancanti, regole non presenti nel ruleset...).

Fail-closed: se lo stato non è `enforced`, `secure` è SEMPRE `False`.

Le verifiche sono REALI (comandi di sola lettura): stato systemd, journal,
`/lib/modules/$(uname -r)`, `iptables -S` / `nft list ruleset`, ipset,
`pve-firewall status` / `proxmox-firewall localnet`. Non si assume mai che
il fatto che `pvesh` abbia accettato una regola equivalga ad applicazione.
"""
import json
import os
import re
import subprocess
import time

IAAS = "info"
CONFIGURED = "configured"
ENFORCED = "enforced"
BLOCKED = "blocked"

NFT_DISABLE_FLAG = "/run/proxmox-nftables-firewall-force-disable"
NFT_BIN = "/usr/libexec/proxmox/proxmox-firewall"

# Estensioni netfilter indispensabili al ruleset generato da pve-firewall
# (ipervisor iptables legacy): connmark per il marking per-VM, conntrack per
# lo stateful filtering, mark/physdev/set usate dalle catene standard.
REQUIRED_EXTENSIONS = ("connmark", "conntrack", "mark", "physdev", "set")

# Il ruleset applicato da pve-firewall contiene almeno la catena base
# PVEFW-FORWARD; la sola presenza del servizio attivo non prova nulla.
MANAGED_RULESET_MARKERS = ("PVEFW-FORWARD", "PVEFW-INPUT", "PVEFW-OUTPUT")

_LOG_MARKERS = (
    "iptables-restore: line", "nft: failed", "failed to apply",
    "status update error", "missing kernel module", "could not load match",
    "can't initialize", "can not initialize", "No chain/target/match",
    "Extension", "ERROR:",
)


def _run(cmd, timeout=8):
    """Esegue un comando di sola lettura; ritorna (rc, stdout, stderr)."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
        return r.returncode, r.stdout or "", r.stderr or ""
    except (OSError, subprocess.SubprocessError) as e:
        return 127, "", str(e)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _service_state(unit):
    rc, out, _ = _run(["systemctl", "is-active", unit])
    cmd_failed = (rc not in (0, 3))  # 3 = inactive, esito valido
    active = (out.strip() or "unknown") if not cmd_failed else "unknown"
    rc2, out2, _ = _run(["systemctl", "is-enabled", unit])
    en_failed = (rc2 not in (0, 1))
    enabled = (out2.strip() or "unknown") if not en_failed else "unknown"
    return {"active": active, "enabled": enabled,
            "indeterminate": bool(cmd_failed or en_failed)}


def _journal_errors(unit, minutes=15):
    rc, out, _ = _run(["journalctl", "-u", unit, "--since",
                       f"{int(minutes)} min ago", "--no-pager", "-o", "cat"],
                      timeout=15)
    lines = [ln for ln in out.splitlines() if ln.strip()]
    hits = [ln for ln in lines if any(m in ln for m in _LOG_MARKERS)]
    return hits[-10:]


def running_kernel():
    rc, out, _ = _run(["uname", "-r"])
    return out.strip() or None


def modules_dir_present(kernel=None):
    kernel = kernel or running_kernel()
    if not kernel:
        return False, None
    d = f"/lib/modules/{kernel}"
    return os.path.isdir(d), d


def modules_available(extensions=REQUIRED_EXTENSIONS):
    """Verifica che le estensioni richieste siano CARICATE o CARICABILI.

    Regola: caricato in lsmod -> ok; assente ma `modinfo` lo risolve nel
    kernel in esecuzione -> ok (autoload possibile); altrimenti mancante.
    Un `lsmod` non eseguibile NON viene trattato come "nessun modulo":
    se i moduli risultano caricabili il servizio non applicherebbe il
    ruleset, ma nessuna verifica e' andata a buon fine -> `unknown`."""
    rc, out, _ = _run(["lsmod"])
    lsmod_ok = (rc == 0)
    loaded = set()
    for ln in out.splitlines()[1:]:
        name = ln.split()[0] if ln.split() else ""
        if name:
            loaded.add(name)
    result = {}
    for ext in extensions:
        mod = f"xt_{ext}"
        if lsmod_ok and mod in loaded:
            result[ext] = {"state": "loaded", "module": mod}
            continue
        rc, out, err = _run(["modinfo", "-F", "filename", mod])
        if rc == 0 and out.strip() and "ERROR" not in err:
            result[ext] = {"state": "available", "module": mod,
                           "path": out.strip()}
        elif rc not in (0, 1):
            # comando non eseguibile/timeout: esito NON determinabile
            result[ext] = {"state": "unknown", "module": mod,
                           "error": (err.strip() or out.strip())[:200]}
        else:
            result[ext] = {"state": "missing", "module": mod,
                           "error": (err.strip() or out.strip())[:200]}
    return result


def _iptables_cmd():
    """Rileva se il backend e' iptables legacy o iptables-nft."""
    rc, out, _ = _run(["iptables", "--version"])
    return out.strip() or "unknown", ("legacy" in out)


def iptables_ruleset():
    """Ruleset iptables effettivo. Ritorna (testo|None, errore)."""
    rc, out, err = _run(["iptables", "-S"])
    if rc != 0 or not (out or "").strip():
        return None, (err or out or "output vuoto").strip()[:200]
    return out, ""


def nft_ruleset():
    """Ruleset nft effettivo. Ritorna testo|None (vuoto = non leggibile)."""
    rc, out, err = _run(["nft", "list", "ruleset"])
    if rc != 0 or not (out or "").strip():
        return None
    return out


def _ruleset_managed_iptables(ipt_text):
    """Il ruleset contiene le catene base generate da pve-firewall?"""
    if not ipt_text:
        return False
    return any(m in ipt_text for m in MANAGED_RULESET_MARKERS)


def _nft_proxmox_present(nft_text):
    """Regole PVE in nft: il backend proxmox-firewall usa una tabella propria
    (es. `table inet proxmox-firewall` o la tabella pve del binario)."""
    if not nft_text:
        return False
    return bool(re.search(r"table\s+\w+\s+proxmox|\bproxmox-firewall\b",
                          nft_text))


def vm_rules_present_iptables(vmid, ipt_text):
    """Catena per-host VM/CT presente ed effettivamente popolata.

    pve-firewall genera `PVEFW-<vmid>-{IN,OUT}` con la prima regola
    `-j CONNMARK --set-mark <vmid>`. Assenza della catena = regole del guest
    NON applicate (anche se configurate nei file .fw)."""
    if not ipt_text:
        return False, "ruleset iptables non leggibile"
    prefix = re.compile(rf"^-N PVEFW-{int(vmid)}-")
    chains = [ln for ln in ipt_text.splitlines() if prefix.match(ln)]
    if not chains:
        return False, (f"catena PVEFW-{vmid}-* assente nel ruleset iptables "
                       f"(regole configurate ma non applicate)")
    marks = [ln for ln in ipt_text.splitlines()
             if f"--set-mark {int(vmid)}" in ln]
    if not marks:
        return False, f"catena PVEFW-{vmid}-* presente ma senza marking CONNMARK"
    return True, f"{len(chains)} catene PVEFW-{vmid}-* con marking applicato"


def vm_rules_present_nft(vmid, nft_text):
    if not nft_text:
        return False, "ruleset nft non leggibile"
    if not _nft_proxmox_present(nft_text):
        return False, "nessuna tabella Proxmox nel ruleset nft"
    if re.search(rf"\b{int(vmid)}\b", nft_text):
        return True, f"regole per vmid {vmid} presenti nel ruleset nft"
    return False, f"ruleset nft senza riferimenti al vmid {vmid}"


def _backend_info():
    """Backend effettivo: nft se il flag force-disable assente e il binario
    proxmox-firewall esiste e il servizio nft e' attivo; altrimenti iptables
    legacy (il backend che emette i messaggi `iptables-restore`).
    Backend non determinabile -> 'unknown' (il chiamante lo tratta come
    BLOCKED: non si assume mai iptables per comodita')."""
    nft_flag = os.path.exists(NFT_DISABLE_FLAG)
    nft_bin = os.path.isfile(NFT_BIN) and os.access(NFT_BIN, os.X_OK)
    nft_svc = _service_state("proxmox-firewall")
    pve_svc = _service_state("pve-firewall")
    pve_active = pve_svc["active"] == "active"
    nft_active = nft_svc["active"] == "active"
    if pve_active and nft_active:
        # entrambi attivi: backend ambiguo, nessuna verifica affidabile
        backend = "unknown"
    elif nft_flag and nft_active:
        # flag di force-disable scritte ma servizio nft ancora attivo:
        # stato incoerente, il ruleset autorevole non e' determinabile
        backend = "unknown"
    elif nft_bin and not nft_flag and nft_active:
        backend = "nftables"
    elif pve_active:
        backend = "iptables"
    elif nft_flag:
        backend = "iptables (force-disable nft presente)"
    else:
        backend = "unknown"
    return {
        "backend": backend,
        "nft_force_disable_flag": nft_flag,
        "nft_binary": nft_bin,
        "pve_firewall": pve_svc,
        "proxmox_firewall": nft_svc,
        "iptables_version": _iptables_cmd()[0],
    }


def status(vmids=None):
    """Valutazione completa, fail-closed, dello stato del firewall di nodo.

    vmids: elenco di VMID/CTID per cui verificare la PRESENZA delle regole
    nel ruleset effettivo. Senza vmids lo stato e' quello del nodo.
    Ritorna: firewall_status, configured, enforced, secure, reason, checked_at,
    piu' dettagli tecnici."""
    checked_at = _now()
    backend = _backend_info()
    kernel = running_kernel()
    mod_dir_ok, mod_dir = modules_dir_present(kernel)
    mods = modules_available()
    missing = [e for e, v in mods.items() if v["state"] == "missing"]
    unknown_mods = [e for e, v in mods.items() if v["state"] == "unknown"]

    # errori recenti del servizio che sta applicando le regole
    errors = _journal_errors("pve-firewall")
    nft_errors = _journal_errors("proxmox-firewall")

    ipt_text, ipt_err = iptables_ruleset()
    nft_text = nft_ruleset()

    backend_name = backend["backend"]
    use_nft = (backend_name == "nftables")
    use_iptables = backend_name.startswith("iptables")

    # configurazione dichiarata (file .fw del nodo/cluster e opzioni guest)
    configured_any = bool(vmids)
    pve_active = backend["pve_firewall"]["active"] == "active"
    nft_active = backend["proxmox_firewall"]["active"] == "active"
    pvefw_enabled = pve_active or nft_active

    details = {
        "kernel": kernel,
        "modules_dir": mod_dir,
        "modules_dir_present": mod_dir_ok,
        "modules": mods,
        "missing_modules": missing,
        "unknown_modules": unknown_mods,
        "apply_errors": errors,
        "nft_apply_errors": nft_errors,
        "ruleset_readable": (bool(ipt_text) if use_iptables
                             else bool(nft_text) if use_nft else False),
        "ruleset_applied": False,
        "backend": backend,
        "vmids": list(vmids or []),
        "per_vmid": {},
    }

    reasons = []
    level = ENFORCED

    if not kernel:
        level = BLOCKED
        reasons.append("kernel in esecuzione non determinabile (uname -r)")
    if not pvefw_enabled:
        level = BLOCKED
        reasons.append("servizio firewall non attivo: pve-firewall="
                       f"{backend['pve_firewall']['active']}, "
                       f"proxmox-firewall="
                       f"{backend['proxmox_firewall']['active']}")
    if backend_name == "unknown":
        level = BLOCKED
        if pve_active and nft_active:
            reasons.append("backend firewall non determinabile: pve-firewall "
                           "e proxmox-firewall entrambi attivi")
        elif backend["nft_force_disable_flag"] and nft_active:
            reasons.append("backend firewall non determinabile: flag "
                           "force-disable nft presente ma servizio "
                           "proxmox-firewall ancora attivo")
        else:
            reasons.append("backend firewall non determinabile: verifica "
                           "dell'enforcement impossibile")
    if missing:
        level = BLOCKED
        reasons.append("moduli kernel mancanti per il kernel in esecuzione "
                       f"({kernel}): {', '.join(missing)}"
                       + ("" if mod_dir_ok else f" — directory {mod_dir} assente"))
    elif unknown_mods:
        level = BLOCKED
        reasons.append("stato dei moduli kernel non determinabile: "
                       + ", ".join(unknown_mods))
    elif not mod_dir_ok:
        level = BLOCKED
        reasons.append(f"directory moduli {mod_dir} assente per il kernel "
                       f"in esecuzione")
    if errors:
        level = BLOCKED
        reasons.append("errori recenti di applicazione pve-firewall: "
                       + errors[-1][:180])
    if nft_errors:
        level = BLOCKED
        reasons.append("errori recenti proxmox-firewall: "
                       + nft_errors[-1][:180])

    # --- prova che il ruleset sia EFFETTIVAMENTE quello gestito da PVE ---
    if use_iptables:
        if not ipt_text:
            level = BLOCKED
            reasons.append("ruleset iptables non leggibile o vuoto"
                           + (f": {ipt_err}" if ipt_err else ""))
        elif not _ruleset_managed_iptables(ipt_text):
            level = BLOCKED
            reasons.append("ruleset iptables senza catene PVE "
                           "(PVEFW-*): regole non applicate")
        else:
            details["ruleset_applied"] = True
    elif use_nft:
        if not nft_text:
            level = BLOCKED
            reasons.append("ruleset nft non leggibile o vuoto")
        elif not _nft_proxmox_present(nft_text):
            level = BLOCKED
            reasons.append("ruleset nft senza tabella Proxmox: regole "
                           "non applicate")
        else:
            details["ruleset_applied"] = True

    # verifica REGOLE EFFETTIVE per i vmid richiesti
    if configured_any:
        for vmid in (vmids or []):
            if use_nft:
                ok, msg = vm_rules_present_nft(vmid, nft_text)
            elif use_iptables:
                ok, msg = vm_rules_present_iptables(vmid, ipt_text)
            else:
                ok, msg = False, "backend non determinabile"
            details["per_vmid"][str(vmid)] = {"enforced": ok, "detail": msg}
            if not ok:
                level = BLOCKED
                reasons.append(f"vmid {vmid}: {msg}")
        details["backend_nft_rules"] = _nft_proxmox_present(nft_text)

    # fail-closed: enforced solo se TUTTO dimostrato e nessun errore residuo
    if level == ENFORCED and not reasons:
        reasons.append("ruleset PVE applicato e verificato"
                       if configured_any else
                       "servizi, moduli e ruleset PVE applicato")
    firewall_status = level
    configured = configured_any or pvefw_enabled
    enforced = (firewall_status == ENFORCED)
    return {
        "firewall_status": firewall_status,
        "configured": bool(configured),
        "enforced": enforced,
        "secure": bool(enforced),   # fail-closed
        "reason": "; ".join(reasons) if reasons else None,
        "checked_at": checked_at,
        "details": details,
    }


def security_state(vmids=None):
    """Sottoinsieme compatto per API/GUI: i sei campi richiesti."""
    s = status(vmids)
    return {k: s[k] for k in ("firewall_status", "configured", "enforced",
                              "secure", "reason", "checked_at")}


def vmids_for_instance(instance_name):
    """VMID dei workload bound all'istanza (per la verifica per-guest)."""
    from .storage import get_store
    st = get_store()
    return [int(v) for v, b in st.data.get("workloads", {}).items()
            if b.get("instance") == instance_name and not b.get("revoked")]
