"""Store persistente del manager: stato istanze, profili, workload, utenti.

File JSON atomico con lock, permessi 0600 (contiene hash credenziali ACL).

Garanzie:
- scrittura atomica: file temporaneo nello stesso filesystem, flush + fsync,
  rename atomico;
- lock fcntl per ogni operazione di persistenza (sicuro tra processi);
- copia di backup .bak mantenuta prima di ogni replace;
- recupero da file corrotto: .bak prima, poi stato iniziale (il file
  corrotto viene conservato come .corrupt-<ts> per diagnosi);
- reload() esplicito per il modello cross-process (il lock di mutazione in
  prm.lock protegge il ciclo leggi-modifica-scrivi).
"""
import fcntl
import json
import os
import shutil
import tempfile
import threading
import time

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
        "backup_keep": 7,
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
            try:
                os.fchmod(lf.fileno(), 0o600)  # F-008: mai world-readable
            except OSError:
                pass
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
                    try:
                        with open(self.path) as f:
                            self.data = json.load(f)
                    except (json.JSONDecodeError, OSError) as e:
                        # recupero: prima la copia .bak, poi stato iniziale
                        bak = self.path + ".bak"
                        if os.path.isfile(bak):
                            try:
                                with open(bak) as f:
                                    self.data = json.load(f)
                                self._note_recovery(
                                    "store corrotto, recuperato da .bak", e)
                            except Exception:
                                self.data = None
                        if self.data is None:
                            self.data = json.loads(json.dumps(DEFAULT_STATE))
                            self._note_recovery(
                                "store corrotto e .bak non valido: stato iniziale", e)
                    if not isinstance(self.data, dict):
                        self.data = json.loads(json.dumps(DEFAULT_STATE))
                    # backfill top-level E ANNIDATO (F-009): le nuove chiavi
                    # di default (es. settings.backup_keep) vengono aggiunte
                    # anche agli store creati da versioni precedenti
                    for k, v in DEFAULT_STATE.items():
                        if isinstance(v, dict) and isinstance(
                                self.data.get(k), dict):
                            for sk, sv in v.items():
                                self.data[k].setdefault(sk, sv)
                        else:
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

    def _note_recovery(self, msg, exc):
        """Conserva il file corrotto e registra l'evento senza ricorsione."""
        try:
            ts = time.strftime("%Y%m%d-%H%M%S")
            shutil.move(self.path, f"{self.path}.corrupt-{ts}")
        except Exception:
            pass
        self.data.setdefault("logs", []).append({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "level": "error",
            "message": msg,
            "detail": str(exc),
        })

    def reload(self):
        """Ricaricamento dallo stato reale su disco (modello cross-process).

        Da usare all'inizio di ogni operazione di mutazione, dentro il lock
        di mutazione (prm.lock.locked_store)."""
        self.load()
        return self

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
                # il .bak rispecchia SEMPRE l'ultimo stato valido scritto:
                # copia post-replace, così un file principale corrotto
                # recupera l'ultima versione integra (e non quella più vecchia)
                try:
                    with open(self.path) as src, \
                            open(self.path + ".bak", "w") as dst:
                        dst.write(src.read())
                        dst.flush()
                        os.fsync(dst.fileno())
                    os.chmod(self.path + ".bak", 0o600)
                except OSError:
                    pass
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
_store_mtime = None


def get_store():
    """Store singleton con refresh automatico cross-process.

    Prima di ogni utilizzo confronta l'mtime del file su disco: se un ALTRO
    processo (CLI, script, secondo worker) ha salvato, lo stato in memoria
    viene ricaricato (A09). Le modifiche non ancora salvate in memoria non
    cambiano l'mtime e quindi non vengono mai perse dal refresh.

    NOTA critica: dentro un lock di mutazione (prm.lock) il refresh è
    DISATTIVATO: il reload sostituirebbe self.data invalidando i riferimenti
    già ottenuti dai chiamanti annidati (aggiornamenti persi). Il reload
    avviene solo all'acquisizione più esterna (lock.locked_store)."""
    global _store, _store_mtime
    if _store is None:
        _store = Store()
        try:
            _store_mtime = os.path.getmtime(_store.path)
        except OSError:
            _store_mtime = None
        return _store
    try:
        # import lazy: evita il ciclo storage -> lock
        from . import lock as _lock
        if getattr(_lock._local, "refcount", 0) > 0:
            return _store
    except Exception:
        pass
    try:
        mt = os.path.getmtime(_store.path)
    except OSError:
        mt = None
    if mt is not None and mt != _store_mtime:
        _store.reload()
        try:
            _store_mtime = os.path.getmtime(_store.path)
        except OSError:
            _store_mtime = mt
    return _store
