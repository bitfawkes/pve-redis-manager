import copy
import importlib
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = os.path.dirname(os.path.dirname(__file__))
# PRM_HOME isolato: mai toccare lo store reale del workspace/produzione
os.environ.setdefault("PRM_HOME", tempfile.mkdtemp(prefix="prm-test-home-"))
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))


class Phase2FixTests(unittest.TestCase):
    def test_pve_token_role_requires_sys_modify_audit(self):
        auth = importlib.import_module("prm.auth")
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self):
                return json.dumps({"data": {"/": {"Sys.Audit": 1,
                                                  "Sys.Modify": 0}}}).encode()
        with patch.object(auth.urllib.request, "urlopen", return_value=Response()):
            out = auth.verify_pve_token(
                "PVEAPIToken=audit@pve!redis=secret",
                {"pve_host": "127.0.0.1", "pve_port": 8006})
        self.assertEqual(out["username"], "audit@pve")
        self.assertEqual(out["role"], "viewer")
        self.assertEqual(out["token"], "")
    def test_no_redis_password_argv(self):
        for rel in ("payload/backend/prm/caps.py",
                    "payload/backend/prm/change.py"):
            path = os.path.join(ROOT, rel)
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn('+= ["-a"', text)

    def test_caps_cli_uses_rediscli_auth_env(self):
        path = os.path.join(ROOT, "payload/backend/prm/caps.py")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn('env["REDISCLI_AUTH"] = password', text)

    def test_normalized_maxmemory(self):
        redisconf = importlib.import_module("prm.redisconf")
        self.assertEqual(redisconf.normalize_redis_value("maxmemory", "1500mb"),
                         redisconf.normalize_redis_value("maxmemory", "1572864000"))

    def test_effective_acl_does_not_return_raw_hash(self):
        acl = importlib.import_module("prm.acl")
        inst = {"port": 6399, "acl_path": "/tmp/users.acl"}
        with patch.object(acl.instances, "get_instance", return_value=inst), \
             patch.object(acl.instances, "_instance_password", return_value=None), \
             patch.object(acl.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "user default on nopass ~* &* +@all\n"
            out = acl.effective_users("cache-test")
        self.assertEqual(out, [{"name": "default", "status": "on"}])
        self.assertNotIn("raw", out[0])

    def test_metrics_overview_excludes_removed_instances(self):
        metrics = importlib.import_module("prm.metrics")
        fd, db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(db)
        with patch.object(metrics, "DB", db), \
             patch.object(metrics.instmod, "list_instances",
                          return_value={"cache-test": {}}):
            metrics.init_db()
            with metrics._conn() as c:
                c.execute("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                           ("cache-test", 100, 1, 100, 1, 2, 3, 4, 5, 6, 0, 0))
                c.execute("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                           ("removed", 100, 1, 100, 1, 2, 3, 4, 5, 6, 0, 0))
                c.commit()
            out = metrics.overview()
        os.unlink(db)
        self.assertEqual([x["name"] for x in out], ["cache-test"])

    def test_firewall_apply_checks_pvesh_return_and_verifies_rule(self):
        workloads = importlib.import_module("prm.workloads")
        entry = {"vmid": 101, "node": "pve", "type": "qemu",
                 "name": "x", "host": "10.0.1.1", "port": 6399,
                 "revoked": False,
                 "rules": [{"type": "out", "dport": 6399,
                             "dest": "10.0.1.1", "action": "ACCEPT",
                             "proto": "tcp", "comment": "test",
                             "direction": "out"}]}
        get_none = MagicMock(returncode=0, stdout="[]", stderr="")
        create_ok = MagicMock(returncode=0, stdout="", stderr="")
        get_ok = MagicMock(returncode=0,
                           stdout=json.dumps([{"action": "ACCEPT",
                                               "dport": 6399,
                                               "type": "out",
                                               "dest": "10.0.1.1"}]),
                           stderr="")
        with patch.object(workloads, "plan_network_policy",
                          return_value=[entry]), \
             patch.object(workloads, "_fw_enabled", return_value=True), \
             patch.object(importlib.import_module("prm.fwstatus"),
                          "security_state",
                          return_value={"firewall_status": "enforced",
                                        "configured": True,
                                        "enforced": True,
                                        "secure": True,
                                        "reason": "ok",
                                        "checked_at": "t"}), \
             patch.object(workloads.subprocess, "run",
                          side_effect=[get_none, create_ok, get_ok]):
            out = workloads.apply_network_policy()
        self.assertTrue(out[0]["applied"])

    def test_firewall_apply_dedup_skips_existing_rule(self):
        # A11: regola equivalente già presente -> nessuna nuova creazione
        workloads = importlib.import_module("prm.workloads")
        entry = {"vmid": 101, "node": "pve", "type": "qemu",
                 "name": "x", "host": "10.0.1.1", "port": 6399,
                 "revoked": False,
                 "rules": [{"type": "out", "dport": 6399,
                             "dest": "10.0.1.1", "action": "ACCEPT",
                             "proto": "tcp", "comment": "test",
                             "direction": "out"}]}
        get_existing = MagicMock(returncode=0,
                                 stdout=json.dumps([{"action": "ACCEPT",
                                                     "dport": 6399,
                                                     "type": "out",
                                                     "dest": "10.0.1.1"}]),
                                 stderr="")
        with patch.object(workloads, "plan_network_policy",
                          return_value=[entry]), \
             patch.object(workloads, "_fw_enabled", return_value=True), \
             patch.object(importlib.import_module("prm.fwstatus"), "security_state",
                          return_value={"firewall_status": "enforced",
                                        "configured": True,
                                        "enforced": True,
                                        "secure": True,
                                        "reason": "ok",
                                        "checked_at": "t"}) as sec, \
             patch.object(workloads.subprocess, "run",
                          side_effect=[get_existing]) as run:
            out = workloads.apply_network_policy()
        self.assertTrue(out[0]["applied"])
        self.assertEqual(run.call_count, 1)  # solo la GET: nessun duplicato
        self.assertEqual(sec.call_count, 1)

    def test_firewall_apply_does_not_claim_success_on_failure(self):
        workloads = importlib.import_module("prm.workloads")
        entry = {"vmid": 101, "node": "pve", "type": "qemu",
                 "name": "x", "host": "10.0.1.1", "port": 6399,
                 "revoked": False,
                 "rules": [{"type": "out", "dport": 6399,
                             "dest": "10.0.1.1", "action": "ACCEPT",
                             "proto": "tcp", "comment": "test",
                             "direction": "out"}]}
        failed = MagicMock(returncode=1, stdout="", stderr="denied")
        with patch.object(workloads, "plan_network_policy",
                          return_value=[entry]), \
             patch.object(workloads, "_fw_enabled", return_value=True), \
             patch.object(importlib.import_module("prm.fwstatus"),
                          "security_state") as fw, \
             patch.object(workloads.subprocess, "run", return_value=failed):
            fw.return_value = {"firewall_status": "enforced",
                                              "configured": True,
                                              "enforced": True,
                                              "secure": True,
                                              "reason": "ok",
                                              "checked_at": "t"}
            with self.assertRaises(RuntimeError):
                workloads.apply_network_policy()

    def test_update_instance_rejects_port_assigned_to_other_instance(self):
        with open(os.path.join(ROOT, "payload/backend/prm/instances.py"),
                  encoding="utf-8") as f:
            text = f.read()
        self.assertIn("porta {v} già assegnata all'istanza", text)

    def test_gui_has_network_policy_apply_button(self):
        with open(os.path.join(ROOT, "payload/gui/pve-redis.js"),
                  encoding="utf-8") as f:
            text = f.read()
        self.assertIn("/workloads/network-policy/apply", text)


if __name__ == "__main__":
    unittest.main()
