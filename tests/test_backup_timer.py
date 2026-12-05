#!/usr/bin/env python3
"""Test unitari timer backup (fase 5, 1.2.0): sync/remove timer, policy API.

SYS_UNIT_DIR è reindirizzato a una directory temporanea: nessuna unit viene
mai scritta in /etc/systemd/system. Le chiamate systemctl sono mockate.
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

_TMP = tempfile.mkdtemp(prefix="prm-test-timers-")
os.environ["PRM_HOME"] = _TMP
os.environ["PRM_TMPFILES_SKIP"] = "1"
os.environ["PRM_SYS_CONF_DIR"] = os.path.join(_TMP, "etc")
os.environ["PRM_SYS_DATA_DIR"] = os.path.join(_TMP, "lib")
os.environ["PRM_SYS_LOG_DIR"] = os.path.join(_TMP, "log")
os.environ["PRM_SYS_RUN_DIR"] = os.path.join(_TMP, "run")
os.environ["PRM_SYS_UNIT_DIR"] = os.path.join(_TMP, "units")
os.environ["PRM_UNIT_PREFIX"] = "pveredis-test-"
os.environ["PRM_INSTANCE_USER_PREFIX"] = "rdstest-"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))

import prm.backup as B   # noqa: E402
import prm.paths as P    # noqa: E402

os.makedirs(P.SYS_UNIT_DIR, exist_ok=True)


def seed_store(instances):
    os.makedirs(P.VAR, exist_ok=True)
    data = {"version": 1, "instances": instances, "profiles": {},
            "workloads": {}, "users": {}, "settings": {"backup_keep": 7},
            "changes": {}, "logs": []}
    with open(P.STORE, "w") as f:
        json.dump(data, f)


class TestSyncTimer(unittest.TestCase):
    def setUp(self):
        seed_store({"t6": {"name": "t6", "port": 6396,
                           "backup_policy": {"enabled": True,
                                             "frequency": "hourly",
                                             "mode": "full", "keep": None}}})
        # cache del singleton store: ricarica forzata per ogni test
        import prm.storage as S
        S._store = None
        S._store_mtime = None

    def test_sync_creates_units_and_enables(self):
        with mock.patch("subprocess.run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="active",
                                         stderr="")
            out = B.sync_backup_timer("t6")
        self.assertTrue(out["active"])
        tpath = os.path.join(P.SYS_UNIT_DIR,
                             "pveredis-test-backup-t6.timer")
        spath = os.path.join(P.SYS_UNIT_DIR,
                             "pveredis-test-backup-t6.service")
        self.assertTrue(os.path.isfile(tpath))
        self.assertTrue(os.path.isfile(spath))
        with open(tpath) as f:
            self.assertIn("OnCalendar=*-*-* *:17:00", f.read())
        with open(spath) as f:
            self.assertIn("prm backup run t6 --mode full", f.read())
        cmds = [c[0][0] for c in run.call_args_list if c[0]]
        self.assertTrue(any(isinstance(x, (list, tuple)) and
                            len(x) > 0 and x[0] == "systemctl" for x in cmds))

    def test_sync_disabled_removes_units(self):
        # prima crea, poi disabilita
        with mock.patch("subprocess.run") as run:
            run.return_value.returncode = 0
            B.sync_backup_timer("t6")
        import prm.storage as S
        S._store = None
        S._store_mtime = None
        seed_store({"t6": {"name": "t6", "port": 6396,
                           "backup_policy": {"enabled": False,
                                             "frequency": "daily",
                                             "mode": "full", "keep": None}}})
        with mock.patch("subprocess.run") as run:
            run.return_value.returncode = 0
            out = B.sync_backup_timer("t6")
        self.assertFalse(out["active"])
        tpath = os.path.join(P.SYS_UNIT_DIR,
                             "pveredis-test-backup-t6.timer")
        self.assertFalse(os.path.exists(tpath))

    def test_policy_crud(self):
        with mock.patch("subprocess.run") as run:
            run.return_value.returncode = 0
            p = B.set_backup_policy("t6", {"enabled": True,
                                           "frequency": "weekly",
                                           "mode": "aof", "keep": 3})
        self.assertEqual(p["frequency"], "weekly")
        self.assertEqual(p["mode"], "aof")
        self.assertEqual(p["keep"], 3)
        got = B.get_backup_policy("t6")
        self.assertEqual(got["mode"], "aof")


if __name__ == "__main__":
    unittest.main(verbosity=2)
