#!/usr/bin/env python3
"""Test isolati del rilevamento ENFORCEMENT firewall (fail-closed).

Scenari richiesti dal prompt 4:
  firewall funzionante / servizio fermo / servizio in errore /
  modulo kernel mancante / kernel senza directory moduli /
  regole configurate ma non applicate / regole applicate /
  backend nftables / cambio backend / enforcement non verificabile,
  piu' l'invariante: MAI `ENFORCED` (e mai `secure`) in condizioni incerte.

Metodo: il modulo esegue comandi di sistema REALI (systemctl, journalctl,
lsmod, modinfo, iptables, nft, uname) attraverso il punto unico `_run`.
Qui si sostituiscono SOLO i risultati di quei comandi con dati controllati:
il codice di valutazione (logica, fail-closed) viene eseguito integralmente.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

_TMP = tempfile.mkdtemp(prefix="prm-test-fw-")
os.environ.setdefault("PRM_HOME", _TMP)
os.environ["PRM_TMPFILES_SKIP"] = "1"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))

import prm.fwstatus as F  # noqa: E402

_NO_FLAG = "/nonexistent/prm-test-force-disable-flag"
_YES_FLAG = os.path.join(_TMP, "force-disable-flag")   # creato nel setUp
_NFT_BIN = os.path.join(_TMP, "proxmox-firewall")      # eseguibile fittizio
_NO_BIN = "/nonexistent/prm-test-proxmox-firewall"

# file che esiste (simula il flag presente) e binario eseguibile (nft)
with open(_YES_FLAG, "w") as _f:
    _f.write("")
with open(_NFT_BIN, "w") as _f:
    _f.write("#!/bin/sh\n")
os.chmod(_NFT_BIN, 0o755)


def fake_runner(rules, default=(127, "", "")):
    """`_run` basato su un dict: tupla-prefisso comando -> (rc, out, err)."""
    def _run(cmd, timeout=8):
        key = tuple(cmd)
        # il pattern piu' specifico (piu' lungo) vince sempre
        for pat in sorted(rules, key=len, reverse=True):
            if key[:len(pat)] == pat:
                return rules[pat]
        return default
    return _run
# --- base: nodo sano, kernel 7.0.14-31, iptables legacy, regole applicate ---
BASE = {
    ("uname", "-r"): (0, "7.0.14-31-pve\n", ""),
    ("systemctl", "is-active", "pve-firewall"): (0, "active\n", ""),
    ("systemctl", "is-enabled", "pve-firewall"): (0, "enabled\n", ""),
    ("systemctl", "is-active", "proxmox-firewall"): (3, "inactive\n", ""),
    ("systemctl", "is-enabled", "proxmox-firewall"): (0, "disabled\n", ""),
    ("journalctl",): (0, "", ""),
    ("lsmod",): (0, "Module                  Size  Used by\n"
                     "xt_connmark            12288  0\n"
                     "xt_conntrack           12288  18\n"
                     "xt_mark                12288  2\n"
                     "xt_physdev             12288  4\n"
                     "xt_set                 20480  10\n", ""),
    ("modinfo",): (0, "/lib/modules/7.0.14-31-pve/xt_x.ko\n", ""),
    ("iptables", "--version"): (0, "iptables v1.8.11 (legacy)\n", ""),
    ("iptables", "-S"): (0,
        "-N PVEFW-FORWARD\n-N PVEFW-INPUT\n-N PVEFW-OUTPUT\n"
        "-N PVEFW-1300-IN\n-N PVEFW-1300-OUT\n"
        "-A PVEFW-1300-IN -j CONNMARK --set-mark 1300\n"
        "-A PVEFW-1300-OUT -j CONNMARK --set-mark 1300\n", ""),
    ("nft", "list", "ruleset"): (0, "table inet f2b-table {}\n", ""),
}

NO_VM_RULES = dict(BASE)
NO_VM_RULES[("iptables", "-S")] = (
    0, "-N PVEFW-FORWARD\n-N PVEFW-9999-IN\n"
       "-A PVEFW-9999-IN -j CONNMARK --set-mark 9999\n", "")

# servizio attivo e moduli ok, ma NESSUN ruleset applicato (falso positivo)
NO_RULESET = dict(BASE)
NO_RULESET[("iptables", "-S")] = (0, "", "")

# iptables -S fallito (permessi/timeout) ma con output parziale
IPTABLES_FAILED = dict(BASE)
IPTABLES_FAILED[("iptables", "-S")] = (1, "-N PVEFW-FORWARD\n", "denied")

# lsmod e modinfo non eseguibili: stato moduli NON determinabile
LSMOD_UNKNOWN = dict(BASE)
LSMOD_UNKNOWN[("lsmod",)] = (127, "", "lsmod: command not found")
LSMOD_UNKNOWN[("modinfo",)] = (127, "", "modinfo: command not found")

# entrambi i servizi attivi: backend ambiguo
BOTH_ACTIVE = dict(BASE)
BOTH_ACTIVE[("systemctl", "is-active", "proxmox-firewall")] = (
    0, "active\n", "")

# systemctl non eseguibile (rc inatteso): servizio non determinabile
SYSTEMCTL_BROKEN = dict(BASE)
SYSTEMCTL_BROKEN[("systemctl", "is-active", "pve-firewall")] = (
    127, "", "systemctl: command not found")

NO_SLOW_MODULES = dict(BASE)
NO_SLOW_MODULES[("lsmod",)] = (
    0, "Module Size Used\nxt_conntrack 1 18\nxt_mark 1 2\n"
       "xt_physdev 1 4\nxt_set 1 10\n", "")

NFT_BASE = dict(BASE)
NFT_BASE[("systemctl", "is-active", "proxmox-firewall")] = (0, "active\n", "")
NFT_BASE[("systemctl", "is-active", "pve-firewall")] = (3, "inactive\n", "")
NFT_BASE[("nft", "list", "ruleset")] = (
    0, "table inet proxmox-firewall {\n  chain guest-1300 {\n"
       "    ip daddr 10.0.1.1 counter accept\n  }\n}\n", "")

NFT_NO_RULES = dict(NFT_BASE)
NFT_NO_RULES[("nft", "list", "ruleset")] = (
    0, "table inet proxmox-firewall {\n  chain base { }\n}\n", "")

NFT_NO_TABLE = dict(NFT_BASE)
NFT_NO_TABLE[("nft", "list", "ruleset")] = (
    0, "table inet f2b-table {\n  chain f2b { }\n}\n", "")

NFT_UNREADABLE = dict(NFT_BASE)
NFT_UNREADABLE[("nft", "list", "ruleset")] = (1, "", "Operation not permitted")


def run_status(rules, vmids=None, flag_exists=False, mod_dir=True,
               nft_bin=True):
    """Esegue F.status con comandi simulati e percorsi controllati."""
    with mock.patch.object(F, "_run", side_effect=fake_runner(rules)), \
         mock.patch.object(F, "NFT_DISABLE_FLAG",
                           _YES_FLAG if flag_exists else _NO_FLAG), \
         mock.patch.object(F, "NFT_BIN", _NFT_BIN if nft_bin else _NO_BIN), \
         mock.patch.object(F.os.path, "isdir", side_effect=lambda p: (
             mod_dir if p.startswith("/lib/modules/") else os.path.isdir(p))):
        return F.status(vmids)


class TestBasicStates(unittest.TestCase):

    def test_enforced_when_rules_applied(self):
        s = run_status(BASE, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.ENFORCED)
        self.assertTrue(s["enforced"])
        self.assertTrue(s["secure"])
        self.assertIsNotNone(s["checked_at"])

    def test_enforced_node_only(self):
        s = run_status(BASE)
        self.assertEqual(s["firewall_status"], F.ENFORCED)
        self.assertTrue(s["secure"])

    def test_required_output_fields(self):
        s = run_status(BASE, vmids=[1300])
        for k in ("firewall_status", "configured", "enforced", "secure",
                  "reason", "checked_at"):
            self.assertIn(k, s)
        self.assertTrue(s["configured"])

    def test_services_stopped_is_blocked(self):
        r = dict(BASE)
        r[("systemctl", "is-active", "pve-firewall")] = (3, "inactive\n", "")
        r[("systemctl", "is-active", "proxmox-firewall")] = (3, "inactive\n", "")
        s = run_status(r, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertIn("servizio firewall non attivo", s["reason"])

    def test_apply_errors_is_blocked(self):
        r = dict(BASE)
        r[("journalctl", "-u", "pve-firewall")] = (
            0, "pve-firewall: iptables-restore: line 24 failed\n", "")
        s = run_status(r, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertIn("errori recenti", s["reason"])

    def test_nft_apply_errors_is_blocked(self):
        r = dict(NFT_BASE)

        def _run(cmd, timeout=8):
            key = tuple(cmd)
            if key[:1] == ("journalctl",) and "proxmox-firewall" in key:
                return (0, "proxmox-firewall: nft: failed to apply\n", "")
            if key[:1] == ("journalctl",):
                return (0, "", "")
            return fake_runner(r)(cmd, timeout)

        with mock.patch.object(F, "_run", side_effect=_run), \
             mock.patch.object(F, "NFT_DISABLE_FLAG", _NO_FLAG), \
             mock.patch.object(F, "NFT_BIN", _NFT_BIN), \
             mock.patch.object(F.os.path, "isdir", side_effect=lambda p: True):
            s = F.status([1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertIn("proxmox-firewall", s["reason"])

    def test_module_missing_is_blocked(self):
        r = dict(NO_SLOW_MODULES)
        r[("modinfo",)] = (1, "", "modinfo: ERROR: Module not found.")
        s = run_status(r, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertIn("moduli kernel mancanti", s["reason"])
        self.assertIn("connmark", s["reason"])

    def test_modules_dir_absent_is_blocked(self):
        s = run_status(BASE, vmids=[1300], mod_dir=False)
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertFalse(s["details"]["modules_dir_present"])

    def test_configured_but_not_applied_is_blocked(self):
        s = run_status(NO_VM_RULES, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertTrue(s["configured"])
        self.assertFalse(s["enforced"])
        self.assertFalse(s["secure"])
        self.assertIn("PVEFW-1300", s["reason"])

    def test_rules_applied_detected(self):
        s = run_status(BASE, vmids=[1300])
        self.assertTrue(s["details"]["per_vmid"]["1300"]["enforced"])

    def test_unreadable_ruleset_is_blocked(self):
        r = dict(BASE)
        r[("iptables", "-S")] = (1, "", "iptables: permission denied")
        s = run_status(r, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertIn("non leggibile", s["reason"])

    def test_unknown_kernel_is_blocked(self):
        r = dict(BASE)
        r[("uname", "-r")] = (0, "", "")
        s = run_status(r, vmids=[1300], mod_dir=False)
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])


class TestNftBackend(unittest.TestCase):

    def test_nft_enforced(self):
        s = run_status(NFT_BASE, vmids=[1300])
        self.assertEqual(s["details"]["backend"]["backend"], "nftables")
        self.assertEqual(s["firewall_status"], F.ENFORCED)
        self.assertTrue(s["secure"])

    def test_nft_without_vm_rules_blocked(self):
        s = run_status(NFT_NO_RULES, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])

    def test_backend_switch_flag_forces_iptables(self):
        # flag presente + solo pve-firewall attivo -> backend iptables
        r = dict(BASE)
        r[("systemctl", "is-active", "proxmox-firewall")] = (3, "inactive\n", "")
        s = run_status(r, vmids=[1300], flag_exists=True)
        self.assertIn("iptables", s["details"]["backend"]["backend"])
        self.assertTrue(s["details"]["backend"]["nft_force_disable_flag"])

    def test_flag_with_nft_service_active_is_blocked(self):
        # flag scritte ma servizio nft ancora attivo: stato incoerente
        s = run_status(NFT_BASE, vmids=[1300], flag_exists=True)
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])

    def test_nft_binary_absent_falls_back(self):
        r = dict(NFT_BASE)
        r[("systemctl", "is-active", "pve-firewall")] = (0, "active\n", "")
        r[("systemctl", "is-active", "proxmox-firewall")] = (3, "inactive\n", "")
        s = run_status(r, vmids=[1300], nft_bin=False)
        self.assertIn("iptables", s["details"]["backend"]["backend"])


class TestDangerousFalsePositives(unittest.TestCase):
    """I falsi ENFORCED piu' pericolosi: nessuno deve passare."""

    def test_active_service_without_ruleset_is_blocked(self):
        # servizio attivo e moduli ok, ma nessun ruleset applicato
        s = run_status(NO_RULESET, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertFalse(s["details"]["ruleset_applied"])

    def test_ruleset_without_pve_chains_is_blocked(self):
        # catene esistenti ma NON di PVE (es. solo docker/fail2ban)
        r = dict(BASE)
        r[("iptables", "-S")] = (
            0, "-N DOCKER\n-N f2b-sshd\n-A DOCKER -j ACCEPT\n"
               "-A INPUT -j f2b-sshd\n", "")
        s = run_status(r, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertIn("PVEFW", s["reason"])

    def test_iptables_failure_is_blocked(self):
        # comando fallito con output parziale: mai ENFORCED
        s = run_status(IPTABLES_FAILED, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])

    def test_empty_output_is_not_enforcement(self):
        # rc=0 ma output vuoto non prova nulla
        r = dict(BASE)
        r[("iptables", "-S")] = (0, "   \n", "")
        s = run_status(r, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])

    def test_undeterminable_modules_is_blocked(self):
        s = run_status(LSMOD_UNKNOWN, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertTrue(s["details"]["unknown_modules"])

    def test_ambiguous_backend_is_blocked(self):
        # pve-firewall e proxmox-firewall entrambi attivi
        s = run_status(BOTH_ACTIVE, vmids=[1300])
        self.assertEqual(s["details"]["backend"]["backend"], "unknown")
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])
        self.assertIn("backend", s["reason"])

    def test_systemctl_failure_is_blocked(self):
        s = run_status(SYSTEMCTL_BROKEN, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])

    def test_nft_without_proxmox_table_is_blocked(self):
        s = run_status(NFT_NO_TABLE, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])

    def test_nft_unreadable_is_blocked(self):
        s = run_status(NFT_UNREADABLE, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.BLOCKED)
        self.assertFalse(s["secure"])

    def test_node_only_requires_applied_ruleset(self):
        s = run_status(BASE)
        self.assertEqual(s["firewall_status"], F.ENFORCED)
        self.assertTrue(s["details"]["ruleset_applied"])


class TestFailClosedInvariant(unittest.TestCase):
    """Invariante: nessuna condizione incerta puo' risultare ENFORCED/secure."""

    def _cases(self):
        stopped = dict(BASE)
        stopped[("systemctl", "is-active", "pve-firewall")] = (3, "inactive\n", "")
        stopped[("systemctl", "is-active", "proxmox-firewall")] = (3, "inactive\n", "")
        err = dict(BASE)
        err[("journalctl", "-u", "pve-firewall")] = (
            0, "iptables-restore: line 24 failed\n", "")
        modmiss = dict(NO_SLOW_MODULES)
        modmiss[("modinfo",)] = (1, "", "ERROR")
        unread = dict(BASE)
        unread[("iptables", "-S")] = (1, "", "denied")
        return [
            ("services stopped", stopped, {}),
            ("apply error", err, {}),
            ("module missing", modmiss, {}),
            ("no modules dir", dict(BASE), {"mod_dir": False}),
            ("rules not applied", NO_VM_RULES, {}),
            ("rules unreadable", unread, {}),
            ("nft no rules", NFT_NO_RULES, {}),
            ("no ruleset", NO_RULESET, {}),
            ("iptables failed", IPTABLES_FAILED, {}),
            ("modules unknown", LSMOD_UNKNOWN, {}),
            ("ambiguous backend", BOTH_ACTIVE, {}),
            ("nft no proxmox table", NFT_NO_TABLE, {}),
            ("nft unreadable", NFT_UNREADABLE, {}),
        ]

    def test_never_enforced_when_uncertain(self):
        for label, rules, kw in self._cases():
            s = run_status(rules, vmids=[1300], **kw)
            self.assertNotEqual(s["firewall_status"], F.ENFORCED,
                                f"{label}: incerto classificato ENFORCED")
            self.assertFalse(s["secure"],
                             f"{label}: secure=True su stato incerto")

    def test_secure_implies_enforced(self):
        for label, rules, kw in self._cases():
            s = run_status(rules, vmids=[1300], **kw)
            if s["secure"]:
                self.assertTrue(s["enforced"], label)
            self.assertEqual(s["secure"], s["enforced"], label)

    def test_only_clean_state_is_enforced(self):
        s = run_status(BASE, vmids=[1300])
        self.assertEqual(s["firewall_status"], F.ENFORCED)
        self.assertTrue(s["secure"])


class TestCompactAndHelpers(unittest.TestCase):

    def test_security_state_fields(self):
        with mock.patch.object(F, "_run", side_effect=fake_runner(BASE)), \
             mock.patch.object(F, "NFT_DISABLE_FLAG", _NO_FLAG), \
             mock.patch.object(F, "NFT_BIN", _NFT_BIN), \
             mock.patch.object(F.os.path, "isdir", side_effect=lambda p: True):
            c = F.security_state([1300])
        self.assertEqual(set(c), {"firewall_status", "configured", "enforced",
                                  "secure", "reason", "checked_at"})
        self.assertTrue(c["secure"])

    def test_vm_rules_iptables(self):
        ok, _ = F.vm_rules_present_iptables(1300, BASE[("iptables", "-S")][1])
        self.assertTrue(ok)
        bad, msg = F.vm_rules_present_iptables(
            1300, NO_VM_RULES[("iptables", "-S")][1])
        self.assertFalse(bad)
        self.assertIn("PVEFW-1300", msg)

    def test_vm_rules_nft(self):
        ok, _ = F.vm_rules_present_nft(
            1300, NFT_BASE[("nft", "list", "ruleset")][1])
        self.assertTrue(ok)
        bad, _ = F.vm_rules_present_nft(
            1300, NFT_NO_RULES[("nft", "list", "ruleset")][1])
        self.assertFalse(bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
