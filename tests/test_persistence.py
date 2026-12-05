#!/usr/bin/env python3
"""Test unitari persistenza/backup (fase 5, versione 1.2.0).

- profilo STANDARD presente e distintivo;
- conformità profilo: rilevamento drift (disco e runtime);
- LAST_BACKUP: scrittura/lettura/validazione/azzera;
- retention per istanza (backup_policy.keep);
- parse_acl_users (restore con identità indipendente);
- render timer systemd e validazione policy backup;
- health: ranking allarmi e rilevamento errori da INFO fake.

Tutto eseguito con PRM_HOME temporaneo: nessun contatto con lo stato reale.
"""
import json
import os
import sys
import tempfile
import unittest

_TMP = tempfile.mkdtemp(prefix="prm-test-persistence-")
os.environ["PRM_HOME"] = _TMP
os.environ["PRM_TMPFILES_SKIP"] = "1"
os.environ["PRM_SYS_CONF_DIR"] = os.path.join(_TMP, "etc-pve-redis")
os.environ["PRM_SYS_DATA_DIR"] = os.path.join(_TMP, "var-lib-pve-redis")
os.environ["PRM_SYS_LOG_DIR"] = os.path.join(_TMP, "var-log-pve-redis")
os.environ["PRM_SYS_RUN_DIR"] = os.path.join(_TMP, "run-pve-redis")
os.environ["PRM_UNIT_PREFIX"] = "pveredis-test-"
os.environ["PRM_INSTANCE_USER_PREFIX"] = "rdstest-"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))

import prm.backup as B          # noqa: E402
import prm.health as H          # noqa: E402
import prm.paths as P           # noqa: E402
import prm.profiles as PF       # noqa: E402


def seed_store(instances=None, profiles=None, settings=None):
    """Scrive uno store minimale nel PRM_HOME temporaneo."""
    os.makedirs(P.VAR, exist_ok=True)
    data = {"version": 1, "instances": instances or {},
            "profiles": profiles or {}, "workloads": {}, "users": {},
            "settings": dict({"backup_keep": 7,
                              "pve_host": "127.0.0.1", "pve_port": 8006},
                             **(settings or {})),
            "changes": {}, "logs": []}
    with open(P.STORE, "w") as f:
        json.dump(data, f)


class TestProfiles(unittest.TestCase):
    def test_standard_profile_exists(self):
        d = PF.BUILTIN_PROFILES["standard"]["directives"]
        self.assertEqual(d["appendonly"], "yes")
        self.assertEqual(d["appendfsync"], "everysec")
        self.assertTrue(d["save"])
        self.assertEqual(PF.BUILTIN_PROFILES["high-durability"]
                         ["directives"]["appendfsync"], "always")
        self.assertIn("standard", PF.PROFILE_CATEGORIES)

    def test_conformance_drift(self):
        inst = {"name": "t1", "profile": "standard", "port": 6391,
                "conf_path": os.path.join(_TMP, "t1.conf"),
                "system_user": "rdstest-t1", "data_dir": _TMP,
                "log_dir": _TMP, "run_dir": _TMP, "bind": "127.0.0.1",
                "acl_path": os.path.join(_TMP, "t1.acl"),
                "enabled": True, "version": "8.0.2"}
        seed_store(instances={"t1": inst},
                   profiles={"standard": {"id": "standard",
                                          "name": "Standard",
                                          "category": "standard",
                                          "description": "x",
                                          "directives":
                                              PF.BUILTIN_PROFILES[
                                                  "standard"]["directives"],
                                          "builtin": True,
                                          "created": "2026-01-01T00:00:00"}})
        # configurazione su disco: appendonly disattivato -> drift
        with open(inst["conf_path"], "w") as f:
            f.write("appendonly no\nappendfsync everysec\nsave 900 1 300 10\n")

        import prm.instances as I
        I.status = lambda name: {"active": "active", "enabled": True}
        I.live_config = lambda name: {"appendonly": "no",
                                      "appendfsync": "everysec",
                                      "save": "900 1 300 10"}
        I.live_info = lambda name: {"aof_enabled": "0"}
        res = PF.check_profile_conformance("t1")
        self.assertEqual(res["status"], "drift")
        names = [m["name"] for m in res["mismatches"]]
        self.assertIn("appendonly", names)
        self.assertIn("aof_enabled", names)

    def test_conformance_ok(self):
        inst = {"name": "t2", "profile": "standard", "port": 6392,
                "conf_path": os.path.join(_TMP, "t2.conf"),
                "system_user": "rdstest-t2", "data_dir": _TMP,
                "log_dir": _TMP, "run_dir": _TMP, "bind": "127.0.0.1",
                "acl_path": os.path.join(_TMP, "t2.acl"),
                "enabled": True, "version": "8.0.2"}
        prof = {"id": "standard", "name": "Standard", "category": "standard",
                "description": "x",
                "directives": {"appendonly": "yes",
                               "appendfsync": "everysec",
                               "save": "900 1 300 10"},
                "builtin": True, "created": "2026-01-01T00:00:00"}
        seed_store(instances={"t2": inst}, profiles={"standard": prof})
        with open(inst["conf_path"], "w") as f:
            f.write("appendonly yes\nappendfsync everysec\nsave 900 1 300 10\n")
        import prm.instances as I
        I.status = lambda name: {"active": "active", "enabled": True}
        I.live_config = lambda name: {"appendonly": "yes",
                                      "appendfsync": "everysec",
                                      "save": "900 1 300 10"}
        I.live_info = lambda name: {"aof_enabled": "1"}
        res = PF.check_profile_conformance("t2")
        self.assertEqual(res["status"], "conforme")


class TestLastBackup(unittest.TestCase):
    def test_roundtrip_valid(self):
        bd = os.path.join(B.BACKUP_ROOT, "t9", "b1")
        os.makedirs(bd)
        rel = B.write_last_backup("t9", "b1")
        self.assertEqual(rel, os.path.join("backups", "t9", "b1"))
        got = B.read_last_backup()
        self.assertEqual(got["instance"], "t9")
        self.assertEqual(got["id"], "b1")

    def test_stale_pointer_rejected(self):
        with open(P.LAST_BACKUP_FILE, "w") as f:
            f.write("var/backup-auditfix-20261204-040919\n")
        self.assertIsNone(B.read_last_backup())
        with open(P.LAST_BACKUP_FILE, "w") as f:
            f.write("/etc/passwd\n")
        self.assertIsNone(B.read_last_backup())
        with open(P.LAST_BACKUP_FILE, "w") as f:
            f.write("../../etc/passwd\n")
        self.assertIsNone(B.read_last_backup())

    def test_clear(self):
        bd = os.path.join(B.BACKUP_ROOT, "t8", "b2")
        os.makedirs(bd)
        B.write_last_backup("t8", "b2")
        B.clear_last_backup_if("t8", "b2")
        self.assertIsNone(B.read_last_backup())


class TestRetention(unittest.TestCase):
    def test_per_instance_keep(self):
        base = os.path.join(B.BACKUP_ROOT, "t3")
        for i in range(5):
            d = os.path.join(base, f"b{i}")
            os.makedirs(d)
            os.utime(d, (1000 + i, 1000 + i))
        seed_store(instances={"t3": {"name": "t3",
                                     "backup_policy": {"keep": 2}}})
        st = __import__("prm.storage", fromlist=["get_store"]).get_store()
        st.reload()
        B._trim_backups(st, "t3")
        left = sorted(os.listdir(base))
        self.assertEqual(left, ["b3", "b4"])  # i 2 più recenti


class TestAclParser(unittest.TestCase):
    def test_parse(self):
        h = "deadbeef" * 8
        text = ("user default on #abc ~* &* +@all\n"
                f"user w100 reset on #{h}"
                " ~app:100:* ~cache:100:* &notify:100"
                " +@all -@admin -@dangerous\n"
                "user offuser reset off nopass ~k:* +@read\n")
        users = B.parse_acl_users(text)
        self.assertEqual(len(users), 2)
        w = users[0]
        self.assertEqual(w["name"], "w100")
        self.assertEqual(w["password"], h)
        self.assertEqual(w["keys"], ["app:100:*", "cache:100:*"])
        self.assertEqual(w["channels"], ["notify:100"])
        self.assertIn("-@admin", w["commands"])
        self.assertFalse(users[1]["on"])
        self.assertTrue(users[1]["nopass"])


class TestTimers(unittest.TestCase):
    def test_render(self):
        t, s = B._render_timer_units("t4", {"frequency": "daily",
                                            "mode": "full"},
                                     "/opt/pve-redis-manager")
        self.assertIn("OnCalendar=*-*-* 03:10:00", t)
        self.assertIn("RandomizedDelaySec=180", t)
        self.assertIn("prm backup run t4 --mode full", s)
        self.assertIn("PRM_HOME=/opt/pve-redis-manager", s)
        t2, _ = B._render_timer_units("t4", {"frequency": "*-*-* *:0/15",
                                             "mode": "rdb"}, "/x")
        self.assertIn("OnCalendar=*-*-* *:0/15", t2)

    def test_validate_policy(self):
        p = B.validate_policy({"enabled": True, "frequency": "daily",
                               "mode": "full", "keep": 5})
        self.assertEqual(p["keep"], 5)
        with self.assertRaises(RuntimeError):
            B.validate_policy({"frequency": "boh", "mode": "full"})
        with self.assertRaises(RuntimeError):
            B.validate_policy({"frequency": "daily", "mode": "wrong"})
        with self.assertRaises(RuntimeError):
            B.validate_policy({"frequency": "daily", "mode": "full",
                               "keep": 0})


class TestHealth(unittest.TestCase):
    def test_rank(self):
        self.assertEqual(
            max((a["level"] for a in
                 [{"level": "warning"}, {"level": "critical"}]),
                key=H._RANK.get), "critical")

    def test_fs_of_tmpfs(self):
        fs = H._fs_of("/dev/shm")
        self.assertIn(fs[1] if fs else None, (None, "tmpfs"))

    def test_markers(self):
        inst = {"log_dir": _TMP, "name": "t5"}
        log = os.path.join(_TMP, "t5.log")
        with open(log, "w") as f:
            f.write("Redis 8.0.2 starting\n")
            f.write("Bad file format reading the append only file\n")
        self.assertEqual(H._log_recovery_markers(inst),
                         ["Bad file format reading the append only file"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
