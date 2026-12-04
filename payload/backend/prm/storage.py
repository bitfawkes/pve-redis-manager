"""Store persistente del manager: stato istanze, profili, workload, utenti.

File JSON atomico con lock, permessi 0600 (contiene hash credenziali ACL).
"""
import fcntl
import json
import os
import tempfile
import threading

from . import paths

_LOCK = threading.RLock()
DEFAULT_STATE = {
    "version": 1,
    "instances": {},      # name -> istanza
    "profiles": {},       # id -> profilo
    "workloads": {},      # vmid (str) -> binding
    "users": {},          # username -> utente locale
    "settings": {
        "bind": paths.DEFAULT_BIND,
        "port": paths.DEFAULT_PORT,
        "default_binary": None,
        "pve_host": "127.0.0.1",
        "pve_port": 8006,
        "history_keep": 50,
    },
    "changes": {},        # id -> staged change
    "logs": [],           # ultimi eventi
}


class Store:
    def __init__(self, path=paths.STORE):
        self.path = path
        self.data = None
        self.load()

    def _locked(self, fn):
        """B09: lock esclusivo su file per ogni operazione di persistenza
        (sicuro anche con più processi/thread concorrenti)."""
        paths.ensure_dirs()
        lock_path = self.path + ".lock"
        with open(lock_path, "w") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                return fn()
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def load(self):
        paths.ensure_dirs()

        def _do():
            with _LOCK:
                if os.path.isfile(self.path):
                    with open(self.path) as f:
                        self.data = json.load(f)
                    for k, v in DEFAULT_STATE.items():
                        self.data.setdefault(k, v)
                else:
                    self.data = json.loads(json.dumps(DEFAULT_STATE))
                    tmp = self.path + ".tmp"
                    with open(tmp, "w") as f:
                        json.dump(self.data, f, indent=2, sort_keys=True)
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(tmp, self.path)
                    os.chmod(self.path, 0o600)
        self._locked(_do)

    def save(self):
        paths.ensure_dirs()

        def _do():
            with _LOCK:
                tmp = self.path + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(self.data, f, indent=2, sort_keys=True)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, self.path)
                os.chmod(self.path, 0o600)
        self._locked(_do)

    def log_event(self, level, message, **extra):
        entry = {"ts": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
                 "level": level, "message": message}
        entry.update(extra)
        self.data.setdefault("logs", []).append(entry)
        del self.data["logs"][:-500]
        self.save()
        return entry


_store = None


def get_store():
    global _store
    if _store is None:
        _store = Store()
    return _store
