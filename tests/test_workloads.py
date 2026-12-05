#!/usr/bin/env python3
"""Test unitari workload e accesso guest (fase 6, versione 1.3.0).

- preset permessi least-privilege (rw/ro/pubsub) e validazione custom;
- validate_guest_bind: rifiuto 0.0.0.0, IP pubblici, IP non locali;
- plan_network_policy: destinazione = guest_bind (mai 127.0.0.1), regole
  in+out, risorse con firewall disabilitato marcate;
- set_workload: default perms rw per i nuovi, binding legacy conservati;
- revoke/restore: utente ACL spento/riacceso senza cancellare il binding;
- _rule_equivalent per regole in/out.
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

_TMP = tempfile.mkdtemp(prefix="prm-test-workloads-")
os.environ["PRM_HOME"] = _TMP
os.environ["PRM_TMPFILES_SKIP"] = "1"
os.environ["PRM_SYS_CONF_DIR"] = os.path.join(_TMP, "etc")
os.environ["PRM_SYS_DATA_DIR"] = os.path.join(_TMP, "lib")
os.environ["PRM_SYS_LOG_DIR"] = os.path.join(_TMP, "log")
os.environ["PRM_SYS_RUN_DIR"] = os.path.join(_TMP, "run")
os.environ["PRM_UNIT_PREFIX"] = "pveredis-test-"
os.environ["PRM_INSTANCE_USER_PREFIX"] = "rdstest-"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))

import prm.instances as I      # noqa: E402
import prm.workloads as W      # noqa: E402


def seed_store(instances=None, workloads=None):
    os.makedirs(os.path.join(_TMP, "var"), exist_ok=True)
    data = {"version": 1,
            "instances": instances or {},
            "profiles": {}, "workloads": workloads or {}, "users": {},
            "settings": {"backup_keep": 7}, "changes": {}, "logs": []}
    with open(os.path.join(_TMP, "var", "store.json"), "w") as f:
        json.dump(data, f)
    import prm.storage as S
    S._store = None
    S._store_mtime = None


class TestPerms(unittest.TestCase):
    def test_presets_least_privilege(self):
        for p in ("rw", "ro", "pubsub"):
            cmds = W.PERMS_PRESETS[p]
            self.assertNotIn("+@admin", cmds)
            self.assertNotIn("+@dangerous", cmds)
            self.assertNotIn("+@all", cmds)
        for p in ("rw", "ro"):
            self.assertIn("-@admin", W.PERMS_PRESETS[p])
        self.assertEqual(W.resolve_perms({"perms": "rw"}),
                         W.PERMS_PRESETS["rw"])
        self.assertEqual(W.resolve_perms({}), W.PERMS_PRESETS[W.PERMS_DEFAULT])

    def test_custom_validation(self):
        self.assertEqual(W.resolve_perms({"perms": "custom",
                                          "commands": "+get +set -@admin"}),
                         "+get +set -@admin")
        with self.assertRaises(RuntimeError):
            W.resolve_perms({"perms": "custom", "commands": "rm -rf /"})
        with self.assertRaises(RuntimeError):
            W.resolve_perms({"perms": "boh"})


class TestGuestBind(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(I.validate_guest_bind("10.0.1.1"), "10.0.1.1")
        self.assertIsNone(I.validate_guest_bind(""))
        self.assertIsNone(I.validate_guest_bind(None))

    def test_rejected(self):
        for bad in ("0.0.0.0", "*", "::"):
            with self.assertRaises(RuntimeError):
                I.validate_guest_bind(bad)
        for pub in ("213.136.75.88", "8.8.8.8", "1.1.1.1"):
            with self.assertRaises(RuntimeError):
                I.validate_guest_bind(pub)


class TestNetworkPolicy(unittest.TestCase):
    def test_plan_dest_guest_bind(self):
        inst = {"name": "t1", "bind": "127.0.0.1", "guest_bind": "10.0.1.1",
                "port": 6390}
        with mock.patch.object(W, "pve_resources", return_value=[
                {"vmid": 1300, "node": "pve", "type": "lxc", "name": "a"},
                {"vmid": 1301, "node": "pve", "type": "lxc", "name": "b"}]):
            with mock.patch.object(W, "get_workload", return_value={
                    "instance": "t1", "username": "w1300"}):
                with mock.patch.object(I, "get_instance", return_value=inst):
                    plan = W.plan_network_policy()
        self.assertEqual(len(plan), 2)
        for e in plan:
            self.assertEqual(e["host"], "10.0.1.1")
            self.assertEqual(e["port"], 6390)
            outs = [r for r in e["rules"] if r["direction"] == "out"]
            ins = [r for r in e["rules"] if r["direction"] == "in"]
            self.assertEqual(len(outs), 1)
            self.assertEqual(len(ins), 1)
            self.assertEqual(outs[0]["dest"], "10.0.1.1")
            self.assertEqual(ins[0]["source"], "10.0.1.1")
            # mai 127.0.0.1 come destinazione guest
            self.assertNotEqual(outs[0]["dest"], "127.0.0.1")

    def test_rule_equivalent(self):
        rule = {"action": "ACCEPT", "proto": "tcp", "dport": 6390,
                "dest": "10.0.1.1", "sport": None, "source": ""}
        x = {"action": "ACCEPT", "proto": "tcp", "dport": "6390",
             "dest": "10.0.1.1"}
        self.assertTrue(W._rule_equivalent(x, rule))
        self.assertFalse(W._rule_equivalent(
            {"action": "DROP", "dport": "6390", "dest": "10.0.1.1"}, rule))


class TestWorkloadLifecycle(unittest.TestCase):
    def _inst(self):
        return {"name": "t1", "port": 6390, "bind": "127.0.0.1",
                "guest_bind": "10.0.1.1", "conf_path": os.path.join(_TMP, "c"),
                "acl_path": os.path.join(_TMP, "a"), "system_user": "u",
                "acl_users": [{"name": "w1300", "on": True,
                               "password": "a" * 64,
                               "keys": ["app:1300:*"], "channels": [],
                               "commands": W.PERMS_PRESETS["rw"]}],
                "data_dir": _TMP, "log_dir": _TMP, "run_dir": _TMP,
                "enabled": True, "version": "8.0.2"}

    def test_revoke_restore(self):
        seed_store(instances={"t1": self._inst()},
                   workloads={"1300": {"vmid": "1300", "instance": "t1",
                                       "username": "w1300",
                                       "password": "b" * 64,
                                       "revoked": False}})
        with mock.patch.object(W.aclmod, "write_acl_file", return_value=""):
            with mock.patch.object(W.aclmod, "apply_acl",
                                   return_value={"applied": "live"}):
                r = W.revoke_workload("1300")
                self.assertTrue(r["revoked"])
                b = W.get_workload("1300")
                self.assertTrue(b["revoked"])
                u = I.get_instance("t1")["acl_users"][0]
                self.assertFalse(u["on"])
                r2 = W.restore_workload("1300")
                self.assertTrue(r2["restored"])
                self.assertTrue(
                    I.get_instance("t1")["acl_users"][0]["on"])

    def test_set_workload_default_perms(self):
        inst = self._inst()
        inst["acl_users"] = []
        seed_store(instances={"t1": inst})
        with mock.patch.object(W.aclmod, "upsert_user"):
            with mock.patch.object(W.aclmod, "write_acl_file"):
                with mock.patch.object(W.aclmod, "apply_acl",
                                       return_value={"applied": "live"}):
                    b = W.set_workload("1300", {"instance": "t1"})
        self.assertEqual(b["perms"], "rw")
        self.assertNotIn("+@all", b["commands"])
        self.assertIn("-@dangerous", b["commands"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
