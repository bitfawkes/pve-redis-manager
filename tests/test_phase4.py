"""Test fase 4 — fix F-001..F-018 (ambiente isolato, nessun dato reale)."""
import copy
import importlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = os.path.dirname(os.path.dirname(__file__))
os.environ.setdefault("PRM_HOME", tempfile.mkdtemp(prefix="prm-t4-home-"))
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))

prm_secrets = importlib.import_module("prm.secrets")
prm_instances = importlib.import_module("prm.instances")
prm_change = importlib.import_module("prm.change")
prm_validate = importlib.import_module("prm.validate")
prm_backup = importlib.import_module("prm.backup")
prm_storage = importlib.import_module("prm.storage")
prm_caps = importlib.import_module("prm.caps")
prm_paths = importlib.import_module("prm.paths")


class FakeStore:
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="prm-t4-")
        self.path = os.path.join(self.tmp, "store.json")
        self.store = prm_storage.Store(self.path)

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestRedaction(unittest.TestCase):
    def test_redact_text_masks_secret_directives(self):
        t = ("bind 127.0.0.1\nrequirepass supersecret123\n"
             "masterauth anothersecret\nmaxmemory 1gb\n")
        out = prm_secrets.redact_text(t)
        self.assertNotIn("supersecret123", out)
        self.assertNotIn("anothersecret", out)
        self.assertIn("requirepass ***", out)
        self.assertIn("masterauth ***", out)
        self.assertIn("maxmemory 1gb", out)

    def test_redact_dict_masks_secret_keys(self):
        obj = {"name": "x", "password": "pw", "requirepass": "rp",
               "nested": {"token": "tk", "keep": 1},
               "list": [{"password": "y"}, "plain"]}
        out = prm_secrets.redact(obj)
        self.assertEqual(out["password"], "***")
        self.assertEqual(out["requirepass"], "***")
        self.assertEqual(out["nested"]["token"], "***")
        self.assertEqual(out["list"][0]["password"], "***")
        self.assertEqual(out["nested"]["keep"], 1)

    def test_masked_value(self):
        self.assertEqual(prm_secrets.masked_value("abc"), "***")
        self.assertEqual(prm_secrets.masked_value(""), "")


class TestStageGuard(unittest.TestCase):
    def setUp(self):
        self.fs = FakeStore()
        self.addCleanup(self.fs.cleanup)

    def _inst(self, conf_text, unit_mem=None):
        conf_path = os.path.join(self.fs.tmp, "redis.conf")
        with open(conf_path, "w") as f:
            f.write(conf_text)
        inst = {"name": "t", "port": 6399, "conf_path": conf_path,
                "binary": "/usr/bin/redis-server", "version": "8.0.2",
                "acl_path": os.path.join(self.fs.tmp, "users.acl"),
                "system_user": "rds-t",
                "default_password_hash": "a" * 64,
                "acl_users": []}
        self.fs.store.data["instances"]["t"] = inst
        self.fs.store.save()
        return inst, unit_mem

    def test_masked_requirepass_is_never_applied(self):
        inst, _ = self._inst("bind 127.0.0.1\nrequirepass REALPASS\n")
        with patch.object(prm_change.instances, "get_instance",
                          return_value=inst), \
             patch.object(prm_change, "get_store",
                          return_value=self.fs.store), \
             patch.object(prm_change.validate, "validate_conf",
                          return_value={"ok": True, "errors": [],
                                        "warnings": [], "notes": []}):
            ch = prm_change.stage_config(
                "t", {"directives": {"requirepass": "***",
                                     "maxmemory": "1gb"}})
        self.assertIn("REALPASS", ch["new_text"])
        self.assertNotIn("requirepass ***", ch["new_text"])

    def test_raw_text_with_masked_requirepass_keeps_real_password(self):
        inst, _ = self._inst("bind 127.0.0.1\nrequirepass REALPASS\n")
        raw = "bind 127.0.0.1\nrequirepass ***\nmaxmemory 2gb\n"
        with patch.object(prm_change.instances, "get_instance",
                          return_value=inst), \
             patch.object(prm_change, "get_store",
                          return_value=self.fs.store), \
             patch.object(prm_change.validate, "validate_conf",
                          return_value={"ok": True, "errors": [],
                                        "warnings": [], "notes": []}):
            ch = prm_change.stage_config("t", {"text": raw})
        self.assertIn("requirepass REALPASS", ch["new_text"])
        self.assertNotIn("requirepass ***", ch["new_text"])

    def test_maxmemory_over_unit_limit_is_blocked(self):
        inst, _ = self._inst("bind 127.0.0.1\nrequirepass REALPASS\n"
                             "maxmemory 1gb\n")
        with patch.object(prm_change.instances, "get_instance",
                          return_value=inst), \
             patch.object(prm_change, "get_store",
                          return_value=self.fs.store), \
             patch.object(prm_change.instances, "_unit_memory_limit",
                          return_value=512 * 1024 * 1024), \
             patch.object(prm_change.validate, "validate_conf",
                          return_value={"ok": True, "errors": [],
                                        "warnings": [], "notes": []}):
            ch = prm_change.stage_config(
                "t", {"directives": {"maxmemory": "2gb"}})
        self.assertFalse(ch["validation"]["ok"])
        self.assertTrue(any(e.get("type") == "memory"
                            for e in ch["validation"]["errors"]))

    def test_maxmemory_margin_warning(self):
        inst, _ = self._inst("bind 127.0.0.1\nrequirepass REALPASS\n"
                             "maxmemory 100mb\n")
        with patch.object(prm_change.instances, "get_instance",
                          return_value=inst), \
             patch.object(prm_change, "get_store",
                          return_value=self.fs.store), \
             patch.object(prm_change.instances, "_unit_memory_limit",
                          return_value=512 * 1024 * 1024), \
             patch.object(prm_change.validate, "validate_conf",
                          return_value={"ok": True, "errors": [],
                                        "warnings": [], "notes": []}):
            ch = prm_change.stage_config(
                "t", {"directives": {"maxmemory": "400mb"}})
        self.assertTrue(ch["validation"]["ok"])
        self.assertTrue(any(w.get("type") == "memory"
                            for w in ch["validation"]["warnings"]))


class TestBootTestHardening(unittest.TestCase):
    def test_safe_binary_rejects_non_redis(self):
        self.assertIsNone(prm_validate._safe_binary("/bin/sh"))
        self.assertIsNone(prm_validate._safe_binary("relative/path"))
        real = shutil.which("redis-server")
        if real:
            self.assertEqual(prm_validate._safe_binary(real),
                             os.path.realpath(real))

    def test_boot_test_uses_nobody(self):
        if shutil.which("redis-server") is None:
            self.skipTest("redis-server non disponibile")
        res = prm_validate.boot_test_conf(
            "bind 127.0.0.1\nsave \"\"\nappendonly no\n")
        self.assertTrue(res.get("ok"), res)


class TestMemoryConsistency(unittest.TestCase):
    def test_states(self):
        self.assertEqual(prm_instances.memory_consistency(0, None)["state"],
                         "unlimited")
        self.assertEqual(prm_instances.memory_consistency(
            4 * 1024**3, 512 * 1024**2)["state"], "danger")
        self.assertEqual(prm_instances.memory_consistency(
            400 * 1024**2, 512 * 1024**2)["state"], "warning")
        self.assertEqual(prm_instances.memory_consistency(
            200 * 1024**2, 512 * 1024**2)["state"], "ok")


class TestStoreFixes(unittest.TestCase):
    def test_lock_file_permissions_0600(self):
        fs = FakeStore()
        self.addCleanup(fs.cleanup)
        fs.store.data["x"] = 1
        fs.store.save()
        self.assertEqual(oct(os.stat(fs.store.path + ".lock").st_mode)[-3:],
                         "600")

    def test_nested_settings_backfill(self):
        fs = FakeStore()
        self.addCleanup(fs.cleanup)
        fs.store.data["settings"].pop("backup_keep", None)
        fs.store.save()
        st2 = prm_storage.Store(fs.store.path)
        self.assertIn("backup_keep", st2.data["settings"])


class TestAofIntegrity(unittest.TestCase):
    def setUp(self):
        self.fs = FakeStore()
        self.addCleanup(self.fs.cleanup)
        self.bd = tempfile.mkdtemp(prefix="prm-aof-")
        self.addCleanup(lambda: shutil.rmtree(self.bd, ignore_errors=True))

    def _mk_backup(self, aof_content):
        aofdir = os.path.join(self.bd, "appendonlydir")
        os.makedirs(aofdir)
        incr = os.path.join(aofdir, "appendonly.aof.1.incr.aof")
        manifest = os.path.join(aofdir, "appendonly.aof.manifest")
        with open(incr, "wb") as f:
            f.write(aof_content)
        with open(manifest, "w") as f:
            f.write("file appendonly.aof.1.incr.aof seq 1 type i\n")
        meta = {"files": {}}
        for fn in ("appendonlydir/appendonly.aof.1.incr.aof",
                   "appendonlydir/appendonly.aof.manifest"):
            p = os.path.join(self.bd, fn)
            meta["files"][fn] = {"sha256": prm_backup._sha256(p),
                                 "size": os.path.getsize(p)}
        with open(os.path.join(self.bd, "meta.json"), "w") as f:
            json.dump(meta, f)
        inst = {"name": "t", "version": "8.0.2"}
        return inst

    def _get_backup(self, inst_name, bid):
        # instrada get_backup sul fixture
        return self.bd, json.load(open(os.path.join(self.bd, "meta.json")))

    def test_verify_never_modifies_backup(self):
        if not shutil.which("redis-check-aof"):
            self.skipTest("redis-check-aof non disponibile")
        self._mk_backup(b"*1\r\n$4\r\nPING\r\n")
        before = {fn: prm_backup._sha256(os.path.join(self.bd, fn))
                  for fn in ("appendonlydir/appendonly.aof.1.incr.aof",
                             "appendonlydir/appendonly.aof.manifest")}
        with patch.object(prm_backup, "get_backup",
                          side_effect=lambda i, b: self._get_backup(i, b)):
            res = prm_backup.verify_backup("t", "bx")
        after = {fn: prm_backup._sha256(os.path.join(self.bd, fn))
                 for fn in before}
        self.assertEqual(before, after, "la verifica ha MODIFICATO il backup")
        self.assertTrue(res["ok"])

    def test_truncated_aof_detected_and_repairable_separately(self):
        if not shutil.which("redis-check-aof"):
            self.skipTest("redis-check-aof non disponibile")
        self._mk_backup(b"*1\r\n$4\r\nPIN")  # troncato
        with patch.object(prm_backup, "get_backup",
                          side_effect=lambda i, b: self._get_backup(i, b)):
            res = prm_backup.verify_backup("t", "bx")
            # hash intatti (backup come copiato) ma aof_check false
            self.assertTrue(res["ok"])
            self.assertFalse(res["files"]["appendonlydir"]["aof_check"])
            self.assertTrue(res["files"]["appendonlydir"].get("repairable"))
            # riparazione esplicita su copia
            with patch.object(prm_backup, "get_store",
                              return_value=self.fs.store):
                rep = prm_backup.repair_backup("t", "bx", confirm=True)
            self.assertTrue(rep["repaired"])
            # verifica post-riparazione: tutto coerente
            res2 = prm_backup.verify_backup("t", "bx")
            self.assertTrue(res2["ok"])
            self.assertTrue(res2["files"]["appendonlydir"]["aof_check"])

    def test_restore_without_data_files_blocked(self):
        aofdir = None  # nessun file dati
        meta = {"files": {"redis.conf": {"sha256": "x", "size": 1},
                          "users.acl": {"sha256": "y", "size": 1}},
                "redis_version": "8.0.2"}
        with open(os.path.join(self.bd, "meta.json"), "w") as f:
            json.dump(meta, f)
        self.fs.store.data["instances"]["t"] = {"version": "8.0.2"}
        self.fs.store.save()
        with patch.object(prm_backup, "get_backup",
                          side_effect=lambda i, b: self._get_backup(i, b)), \
             patch.object(prm_backup, "verify_backup",
                          return_value={"ok": True, "files": {}}), \
             patch.object(prm_backup, "get_store",
                          return_value=self.fs.store):
            with self.assertRaises(RuntimeError):
                prm_backup.restore_backup("t", "bx", confirm=True)
            # con allow_empty esplicito procede fino al ripristino in loco
            # (che fallirà senza istanza reale, ma la guardia è superata)
            with self.assertRaises(RuntimeError) as ctx:
                prm_backup.restore_backup("t", "bx", confirm=True,
                                          allow_empty=True)
            self.assertNotIn("dataset vuoto", str(ctx.exception))


class TestLifecycle(unittest.TestCase):
    def test_orphan_cleanup_requires_confirmation(self):
        with self.assertRaises(RuntimeError):
            prm_instances.cleanup_orphan(1234, confirm=False)

    def test_history_removed_on_delete(self):
        fs = FakeStore()
        self.addCleanup(fs.cleanup)
        hist = os.path.join(fs.tmp, "var", "history", "t")
        os.makedirs(hist)
        with open(os.path.join(hist, "x"), "w") as f:
            f.write("x")
        inst = {"name": "t", "system_user": "rds-t", "enabled": False,
                "port": 6399, "data_dir": os.path.join(fs.tmp, "d"),
                "log_dir": os.path.join(fs.tmp, "l"),
                "conf_dir": os.path.join(fs.tmp, "c")}
        fs.store.data["instances"]["t"] = inst
        fs.store.save()
        with patch.object(prm_instances, "control", return_value=None), \
             patch.object(prm_instances, "_user_exists", return_value=False), \
             patch.object(prm_instances.subprocess, "run"), \
             patch.object(prm_instances.paths, "HISTORY_DIR",
                          os.path.join(fs.tmp, "var", "history")), \
             patch.object(prm_instances, "get_store",
                          return_value=fs.store):
            prm_instances._delete_locked(fs.store, "t", keep_data=False)
        self.assertFalse(os.path.isdir(hist))


class TestCapsNormalization(unittest.TestCase):
    def test_report_binary_realpath(self):
        if not shutil.which("redis-server"):
            self.skipTest("redis-server non disponibile")
        real = os.path.realpath(shutil.which("redis-server"))
        ping = MagicMock(returncode=0, stdout="PONG", stderr="")
        cfg = MagicMock(returncode=0,
                        stdout="port\n6553\nmaxmemory\n0\n", stderr="")
        stop = MagicMock(returncode=0, stdout="", stderr="")
        with patch.object(prm_caps, "parse_version", return_value="8.0.2"), \
             patch.object(prm_caps, "_cli", side_effect=[ping, cfg, stop]), \
             patch.object(prm_caps, "_probe_hot",
                          return_value=(True, None)), \
             patch.object(prm_caps, "save_report") as save, \
             patch.object(prm_caps, "free_port", return_value=6553), \
             patch.object(prm_caps.subprocess, "run") as run:
            run.return_value.returncode = 0
            prm_caps.calibrate(shutil.which("redis-server"))
            rep = save.call_args[0][0]
            self.assertEqual(rep["binary"], real)


if __name__ == "__main__":
    unittest.main()
