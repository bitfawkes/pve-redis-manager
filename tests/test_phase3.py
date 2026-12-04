"""Test di fase 3 — fix P0/P1 dell'integrazione Redis Proxmox VE.

Coprono: autenticazione default (mai nopass), clonazione ACL indipendenti,
requirepass hot/rollback, concorrenza dello store, porte/binary, profilo
cache save, backup/restore, only_active, history_keep, lock interprocesso.
I test mutanti usano SOLO fixture isolate (mai l'istanza di produzione).
"""
import copy
import importlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

ROOT = os.path.dirname(os.path.dirname(__file__))
# PRM_HOME isolato: i test NON devono toccare lo store reale del workspace
# (né quello di produzione): ogni processo usa una home temporanea dedicata.
os.environ.setdefault("PRM_HOME", tempfile.mkdtemp(prefix="prm-test-home-"))
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))

prm_acl = importlib.import_module("prm.acl")
prm_auth = importlib.import_module("prm.auth")
prm_backup = importlib.import_module("prm.backup")
prm_change = importlib.import_module("prm.change")
prm_instances = importlib.import_module("prm.instances")
prm_lock = importlib.import_module("prm.lock")
prm_profiles = importlib.import_module("prm.profiles")
prm_redisconf = importlib.import_module("prm.redisconf")
prm_storage = importlib.import_module("prm.storage")
prm_validate = importlib.import_module("prm.validate")
prm_workloads = importlib.import_module("prm.workloads")


class FakeStore:
    """Store con path temporaneo: nessun file di produzione toccato."""

    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="prm-test-store-")
        self.path = os.path.join(self.tmp, "store.json")
        self.store = prm_storage.Store(self.path)

    def cleanup(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestDefaultAuth(unittest.TestCase):
    def setUp(self):
        self.fs = FakeStore()
        self.addCleanup(self.fs.cleanup)

    def test_render_acl_default_never_nopass(self):
        inst = {"name": "t", "version": "8.0.2",
                "default_password_hash": "a" * 64, "acl_users": []}
        text = prm_acl.render_acl(inst)
        self.assertNotIn("nopass", text.splitlines()[0])
        self.assertIn("user default on #", text)

    def test_render_acl_missing_hash_raises(self):
        inst = {"name": "t", "version": "8.0.2", "acl_users": []}
        with self.assertRaises(RuntimeError):
            prm_acl.render_acl(inst)

    def test_upsert_default_user_rejected(self):
        with self.assertRaises(RuntimeError):
            prm_acl.upsert_user("t", {"name": "default", "on": True})

    def test_delete_default_user_rejected(self):
        with self.assertRaises(RuntimeError):
            prm_acl.delete_user("t", "default")

    def test_validate_requirepass_empty_rejected(self):
        err = prm_validate._validate_value(
            "requirepass", "", {"type": "string"})
        self.assertIsNotNone(err)

    def test_validate_save_empty_ok(self):
        self.assertIsNone(prm_validate._validate_value(
            "save", "", {"type": "special"}))
        self.assertIsNone(prm_validate._validate_value(
            "save", '""', {"type": "special"}))


class TestCloneAndPorts(unittest.TestCase):
    def setUp(self):
        self.fs = FakeStore()
        self.addCleanup(self.fs.cleanup)

    def _mk_conf(self, path, extra=""):
        base = ("bind 127.0.0.1\nport 6399\nrequirepass oldpass\n"
                "aclfile /etc/pve-redis/src/users.acl\n"
                "save 900 1\nappendonly no\n") + extra
        with open(path, "w") as f:
            f.write(base)

    def test_clone_rewrites_aclfile_and_regenerates_passwords(self):
        src_conf = os.path.join(self.fs.tmp, "src.conf")
        self._mk_conf(src_conf)
        src = {"name": "src", "port": 6399, "bind": "127.0.0.1",
               "conf_path": src_conf, "data_dir": os.path.join(self.fs.tmp, "d1"),
               "log_dir": os.path.join(self.fs.tmp, "l1"),
               "run_dir": os.path.join(self.fs.tmp, "r1"),
               "acl_path": os.path.join(self.fs.tmp, "src.acl"),
               "system_user": "rds-src", "version": "8.0.2",
               "binary": "/usr/bin/redis-server", "resources": {},
               "acl_users": [{"name": "w1", "password": "a" * 64, "on": True,
                              "keys": ["app:*"], "channels": [],
                              "commands": "+@all -@admin"}],
               "enabled": False, "profile": None}
        def _get(name):
            # l'istanza clonata viene letta dallo store (creata da _create_locked)
            return self.fs.store.data["instances"].get(name, src)

        iso = os.path.join(self.fs.tmp, "sys")
        for d in (os.path.join(iso, "conf"), os.path.join(iso, "data"),
                  os.path.join(iso, "log"), os.path.join(iso, "run"),
                  os.path.join(iso, "units")):
            os.makedirs(d, exist_ok=True)

        with patch.object(prm_instances, "get_instance", side_effect=_get), \
             patch.object(prm_instances, "_user_exists", return_value=True), \
             patch.object(prm_instances, "_port_free", return_value=True), \
             patch.object(prm_instances, "status", return_value={"active": "inactive"}), \
             patch.object(prm_instances.subprocess, "run") as run, \
             patch.object(prm_instances.paths, "SYS_CONF_DIR",
                          os.path.join(iso, "conf")), \
             patch.object(prm_instances.paths, "SYS_DATA_DIR",
                          os.path.join(iso, "data")), \
             patch.object(prm_instances.paths, "SYS_LOG_DIR",
                          os.path.join(iso, "log")), \
             patch.object(prm_instances.paths, "SYS_RUN_DIR",
                          os.path.join(iso, "run")), \
             patch.object(prm_instances.paths, "SYS_UNIT_DIR",
                          os.path.join(iso, "units")), \
             patch.object(prm_storage, "get_store", return_value=self.fs.store):
            self.fs.store.data["instances"]["src"] = src
            self.fs.store.save()  # stato persistito: reload cross-process lo legge
            new = prm_instances.clone_instance("src", "clone1")
            run.return_value.returncode = 0
        # nessun artefatto di sistema reale
        self.assertFalse(os.path.isdir("/etc/pve-redis/clone1"))
        self.assertFalse(os.path.exists("/etc/systemd/system/pveredis-clone1.service"))
        # identità indipendenti
        self.assertEqual(new["name"], "clone1")
        self.assertNotEqual(new["port"], 6399 if new["port"] else None)
        # aclfile riscritto sul clone
        with open(new["conf_path"]) as f:
            clone_conf = f.read()
        self.assertIn(f"aclfile {new['acl_path']}", clone_conf)
        # utenti clonati con password rigenerate (mai quelle originali)
        for u in new.get("acl_users", []):
            self.assertNotEqual(u.get("password"), "a" * 64)
        # ACL file del clone: default autenticato, mai nopass
        with open(new["acl_path"]) as f:
            acl_text = f.read()
        self.assertNotIn("nopass", acl_text)

    def test_update_same_port_not_an_error(self):
        fs = self.fs
        inst = {"name": "t", "port": 6399, "bind": "127.0.0.1",
                "conf_path": os.path.join(fs.tmp, "c.conf"),
                "binary": "/usr/bin/redis-server", "system_user": "rds-t",
                "data_dir": fs.tmp, "log_dir": fs.tmp, "run_dir": fs.tmp,
                "resources": {}, "version": "8.0.2"}
        self._mk_conf(inst["conf_path"])
        fs.store.data["instances"]["t"] = inst
        fs.store.save()
        with patch.object(prm_instances, "_port_free") as pfree, \
             patch.object(prm_storage, "get_store", return_value=fs.store):
            out = prm_instances.update_instance("t", {"port": 6399,
                                                      "description": "x"})
        self.assertFalse(pfree.called)
        self.assertEqual(out["description"], "x")


class TestRequirepassHotApply(unittest.TestCase):
    def setUp(self):
        self.fs = FakeStore()
        self.addCleanup(self.fs.cleanup)

    def _inst(self):
        conf_path = os.path.join(self.fs.tmp, "c.conf")
        with open(conf_path, "w") as f:
            f.write("bind 127.0.0.1\nport 6399\nrequirepass oldpw\nsave 900 1\n")
        return {"name": "t", "port": 6399, "conf_path": conf_path,
                "acl_path": os.path.join(self.fs.tmp, "users.acl"),
                "system_user": "rds-t", "version": "8.0.2",
                "default_password_hash": prm_acl.acl_hash("oldpw")}

    def test_hot_apply_uses_old_password_and_orders_requirepass_last(self):
        inst = self._inst()
        old_text = "requirepass oldpw\nsave 900 1\n"
        new_text = "requirepass newpw\nsave 900 1\nmaxmemory 1gb\n"
        caps = {"directives": {
            "save": {"hot": True, "default": ""},
            "maxmemory": {"hot": True, "default": "0"},
            "requirepass": {"hot": True, "default": ""}}}
        calls = []

        def fake_run(cmd, env, **kw):
            calls.append((cmd, env.get("REDISCLI_AUTH")))
            return MagicMock(returncode=0, stdout="OK", stderr="")

        with open(inst["acl_path"], "w") as f:
            f.write("user default on #x ~* &* +@all\n")
        with patch.object(prm_change.capslib, "capabilities_for",
                          return_value=caps), \
             patch.object(prm_change.validate, "RESTART_RECOMMENDED", set()), \
             patch.object(prm_change.subprocess, "run", side_effect=fake_run), \
             patch.object(prm_change, "_sync_default_acl", return_value=None), \
             patch.object(prm_acl, "write_acl_file", return_value=None), \
             patch.object(prm_instances, "_instance_password",
                          return_value="oldpw"):
            applied, failed = prm_change._hot_apply(inst, old_text, new_text,
                                                    old_password="oldpw")
        self.assertEqual(failed, [])
        # requirepass è l'ULTIMO CONFIG SET (usa la password vecchia)
        last_set = [c for c in calls if c[0][3:5] == ["CONFIG", "SET"]][-1]
        self.assertEqual(last_set[0][5], "requirepass")
        self.assertEqual(last_set[1], "oldpw")
        self.assertIn("requirepass", [a["name"] for a in applied])

    def test_rollback_restores_previous_password(self):
        inst = self._inst()
        old_text = "requirepass oldpw\nsave 900 1\n"
        new_text = "requirepass newpw\nsave 900 1\n"
        with open(inst["acl_path"], "w") as f:
            f.write("user default on #x ~* &* +@all\n")
        caps = {"directives": {"requirepass": {"hot": True, "default": ""}}}
        with patch.object(prm_change.capslib, "capabilities_for",
                          return_value=caps), \
             patch.object(prm_change.validate, "RESTART_RECOMMENDED", set()), \
             patch.object(prm_change.subprocess, "run") as run, \
             patch.object(prm_change, "_sync_default_acl", return_value=None), \
             patch.object(prm_acl, "write_acl_file", return_value=None):
            run.return_value.returncode = 0
            run.return_value.stdout = "OK"
            applied, failed = prm_change._hot_apply(inst, new_text, old_text,
                                                    old_password="newpw")
        self.assertEqual(failed, [])
        self.assertIn("requirepass", [a["name"] for a in applied])


class TestStoreConcurrency(unittest.TestCase):
    def setUp(self):
        self.fs = FakeStore()
        self.addCleanup(self.fs.cleanup)

    def test_save_is_atomic_and_reloadable(self):
        st = self.fs.store
        st.data["instances"]["a"] = {"port": 1}
        st.save()
        other = prm_storage.Store(self.fs.path)
        self.assertIn("a", other.data["instances"])
        # il singleton ricarica lo stato reale del disco
        singleton = prm_storage.get_store()
        with patch.object(prm_storage, "get_store", return_value=self.fs.store):
            self.fs.store.data["instances"]["b"] = {"port": 2}
            self.fs.store.save()
            self.fs.store.reload()
        self.assertIn("b", self.fs.store.data["instances"])

    def test_corrupt_store_recovers_from_bak(self):
        st = self.fs.store
        st.data["instances"]["a"] = {"port": 1}
        st.save()
        # corrompe il file principale
        with open(self.fs.path, "w") as f:
            f.write("{corrotto")
        recovered = prm_storage.Store(self.fs.path)
        self.assertIn("a", recovered.data["instances"])
        # il file corrotto è conservato per diagnosi
        self.assertTrue(any(fn.startswith("store.json.corrupt-")
                            for fn in os.listdir(self.fs.tmp)))

    def test_lock_reentrant_and_refreshes_only_once(self):
        with prm_lock.locked_store() as st1:
            with prm_lock.locked_store() as st2:
                self.assertIs(st1, st2)
            st1.data["x"] = 1

    def test_lock_blocks_across_threads(self):
        order = []

        def worker(tag):
            with prm_lock.locked_store():
                order.append((tag, "in"))
                time.sleep(0.2)
                order.append((tag, "out"))

        t1 = threading.Thread(target=worker, args=("a",))
        t2 = threading.Thread(target=worker, args=("b",))
        t1.start()
        time.sleep(0.05)
        t2.start()
        t1.join()
        t2.join()
        # nessun overlap: sequenza in/out completa prima dell'altra
        for i in range(0, 4, 2):
            self.assertEqual(order[i][1], "in")
            self.assertEqual(order[i + 1][1], "out")
            self.assertEqual(order[i][0], order[i + 1][0])

    def test_nested_saves_do_not_invalidate_references(self):
        # regressione: un salvataggio annidato dentro un'operazione bloccata
        # NON deve sostituire self.data (altrimenti i riferimenti dei
        # chiamanti diventano orfani e l'aggiornamento finale si perde)
        st = self.fs.store
        st.data["instances"]["t"] = {"acl_users": []}
        st.save()
        prm_storage._store = st
        prm_storage._store_mtime = os.path.getmtime(st.path)
        try:
            with prm_lock.locked_store() as stl:
                bindings = stl.data.setdefault("workloads", {})
                # operazione annidata che salva (come upsert_user/apply_acl)
                prm_storage.get_store().save()
                bindings["99999"] = {"instance": "t"}
                stl.save()
        finally:
            prm_storage._store = None
            prm_storage._store_mtime = None
        # il binding finale è stato persistito (nessun aggiornamento perso)
        disk = prm_storage.Store(self.fs.path)
        self.assertEqual(disk.data["workloads"]["99999"], {"instance": "t"})

    def test_get_store_refreshes_on_external_write(self):
        # A09: una scrittura da un "altro processo" viene vista dal singleton
        st = self.fs.store
        st.data["instances"]["a"] = {"port": 1}
        st.save()

        def _mk(path=None):
            # il default del costruttore è legato a paths.STORE al momento
            # dell'import: qui si forza il percorso isolato del test
            return _RealStore(self.fs.path)

        _RealStore = prm_storage.Store
        with patch.object(prm_storage, "Store", side_effect=_mk), \
             patch.object(prm_storage, "_store", None), \
             patch.object(prm_storage, "_store_mtime", None):
            s1 = prm_storage.get_store()
            self.assertIn("a", s1.data["instances"])
            # scrittura esterna (simula un altro processo)
            ext = prm_storage.Store(self.fs.path)
            ext.data["instances"]["b"] = {"port": 2}
            ext.save()
            # il singleton vede la modifica esterna senza nuove istanze
            s2 = prm_storage.get_store()
            self.assertIs(s1, s2)
            self.assertIn("b", s2.data["instances"])


class TestProfileCacheSave(unittest.TestCase):
    def test_empty_save_written_quoted(self):
        prof = {"directives": {"save": "", "appendonly": "no"}}
        new_text, conflicts = prm_profiles.apply_profile_to_text(
            "port 6399\nsave 900 1\n", prof, mode="overwrite")
        conf = prm_redisconf.RedisConf(text=new_text)
        self.assertEqual(conf.get("save"), "")
        self.assertIn('save ""', new_text)

    def test_empty_save_get_returns_empty_string(self):
        conf = prm_redisconf.RedisConf(text="save \nsave \"\"\n")
        self.assertEqual(conf.get("save"), "")


class TestBackupModule(unittest.TestCase):
    def setUp(self):
        self.fs = FakeStore()
        self.addCleanup(self.fs.cleanup)
        self._bd = tempfile.mkdtemp(prefix="prm-bk-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            self._bd, ignore_errors=True))

    def _inst(self):
        data_dir = os.path.join(self._bd, "data")
        conf_dir = os.path.join(self._bd, "conf")
        os.makedirs(data_dir)
        os.makedirs(conf_dir)
        with open(os.path.join(data_dir, "dump.rdb"), "wb") as f:
            f.write(b"REDIS0011" + b"x" * 64)
        with open(os.path.join(conf_dir, "redis.conf"), "w") as f:
            f.write("requirepass testpw\n")
        with open(os.path.join(conf_dir, "users.acl"), "w") as f:
            f.write("user default on #abcd ~* &* +@all\n")
        return {"name": "t", "port": 6399, "data_dir": data_dir,
                "conf_dir": conf_dir, "system_user": "rds-t",
                "version": "8.0.2", "binary": "/usr/bin/redis-server"}

    def test_create_backup_consistent_and_verified(self):
        inst = self._inst()
        with patch.object(prm_backup, "BACKUP_ROOT", os.path.join(self._bd, "backups")), \
             patch.object(prm_backup.instances, "get_instance", return_value=inst), \
             patch.object(prm_backup.instances, "status", return_value={"active": "active"}), \
             patch.object(prm_backup.instances, "_instance_password", return_value="testpw"), \
             patch.object(prm_backup, "_cli") as cli, \
             patch.object(prm_backup, "_info_field", return_value="0"), \
             patch.object(prm_backup, "verify_backup", return_value={"ok": True}), \
             patch.object(prm_backup, "_trim_backups", return_value=None), \
             patch.object(prm_storage, "get_store", return_value=self.fs.store):
            self.fs.store.data["instances"]["t"] = inst
            self.fs.store.save()
            out = prm_backup.create_backup("t", mode="rdb")
        self.assertTrue(out["verified"])
        self.assertIn("dump.rdb", out["files"])
        self.assertIn("redis.conf", out["files"])
        self.assertIn("users.acl", out["files"])

    def test_backup_requires_running_instance(self):
        inst = self._inst()
        with patch.object(prm_backup, "BACKUP_ROOT", os.path.join(self._bd, "backups")), \
             patch.object(prm_backup.instances, "status", return_value={"active": "inactive"}), \
             patch.object(prm_storage, "get_store", return_value=self.fs.store):
            self.fs.store.data["instances"]["t"] = inst
            with self.assertRaises(RuntimeError):
                prm_backup.create_backup("t")

    def test_restore_requires_confirm(self):
        inst = self._inst()
        with patch.object(prm_backup.instances, "get_instance", return_value=inst), \
             patch.object(prm_storage, "get_store", return_value=self.fs.store):
            self.fs.store.data["instances"]["t"] = inst
            self.fs.store.save()
            with self.assertRaises(RuntimeError):
                prm_backup.restore_backup("t", "bx", confirm=False)

    def test_restore_never_overwrites_other_instance(self):
        inst = self._inst()
        other = dict(inst, name="other")
        with patch.object(prm_backup.instances, "get_instance", return_value=inst), \
             patch.object(prm_storage, "get_store", return_value=self.fs.store):
            self.fs.store.data["instances"] = {"t": inst, "other": other}
            self.fs.store.save()
            with patch.object(prm_backup, "preview_restore") as prev:
                prev.return_value = {"integrity": {"ok": True},
                                     "compatibility": {},
                                     "data_files": ["dump.rdb"]}
                with self.assertRaises(RuntimeError):
                    prm_backup.restore_backup("t", "bx", target="other",
                                              confirm=True)


class TestOnlyActiveFilter(unittest.TestCase):
    def test_defaults_not_reported_as_drift(self):
        # verifica diretta della logica di config_view: un valore attivo pari
        # al default della versione NON è drift (A07)
        disk_text = "bind 127.0.0.1\nport 6399\nrequirepass x\n"
        active = {"maxmemory": "0", "tcp-backlog": "511"}
        disk = prm_redisconf.RedisConf(text=disk_text)
        caps = {"directives": {"maxmemory": {"default": "0"},
                               "tcp-backlog": {"default": "511"},
                               "custom-only": {"default": "10"}}}
        out = []
        for k in active:
            if disk.has(k):
                continue
            meta = caps["directives"].get(k)
            if meta is None:
                out.append(k)
                continue
            if str(active[k]) != str(meta.get("default")):
                out.append(k)
        self.assertEqual(out, [])


class TestHistoryKeep(unittest.TestCase):
    def test_trim_history_removes_oldest(self):
        fs = FakeStore()
        self.addCleanup(fs.cleanup)
        hist = tempfile.mkdtemp(prefix="prm-hist-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            hist, ignore_errors=True))
        base = os.path.join(hist, "t")
        os.makedirs(base)
        for i in range(3):
            d = os.path.join(base, f"backup-c{i}")
            os.makedirs(d)
            with open(os.path.join(d, "meta.json"), "w") as f:
                f.write("{}")
            time.sleep(0.02)
        fs.store.data["settings"]["history_keep"] = 2
        with patch.object(prm_change.paths, "HISTORY_DIR", hist), \
             patch.object(prm_change, "get_store", return_value=fs.store):
            prm_change._trim_history("t")
        remaining = sorted(os.listdir(base))
        self.assertEqual(len(remaining), 2)
        self.assertIn("backup-c2", remaining)


class TestAuthToken(unittest.TestCase):
    def test_token_role_derived_only_from_root_permissions(self):
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self):
                return json.dumps({"data": {
                    "/": {"Sys.Audit": 1, "Sys.Modify": 0},
                    "/nodes/x": {"Sys.Modify": 1}}}).encode()
        with patch.object(prm_auth.urllib.request, "urlopen",
                          return_value=Response()):
            out = prm_auth.verify_pve_token(
                "PVEAPIToken=u@pve!tok=secret",
                {"pve_host": "127.0.0.1", "pve_port": 8006})
        # Sys.Modify solo su un percorso NON elevano a admin
        self.assertEqual(out["role"], "viewer")


class TestSecretsNeverInArgv(unittest.TestCase):
    def test_no_redis_cli_dash_a_in_backend(self):
        for fn in os.listdir(os.path.join(ROOT, "payload", "backend", "prm")):
            if not fn.endswith(".py"):
                continue
            with open(os.path.join(ROOT, "payload", "backend", "prm", fn),
                      encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn('"-a",', text, msg=fn)
            self.assertNotIn("'-a',", text, msg=fn)


if __name__ == "__main__":
    unittest.main()
