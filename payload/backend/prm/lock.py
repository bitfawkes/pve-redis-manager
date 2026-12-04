"""Lock operazionali interprocesso per le mutazioni del manager.

Un UNICO lock globale di mutazione protegge il ciclo leggi-modifica-scrivi
sullo store JSON tra processi distinti (API manager, CLI 'prm', script):
- flock esclusivo su file (rilascio automatico alla morte del processo:
  niente lock orfani persistenti);
- timeout di acquisizione con errore esplicito;
- rientro sicuro per thread (uvicorn esegue gli endpoint sync nel
  threadpool) e per chiamate annidate nello stesso thread (es.
  create_instance -> control).

La lettura non usa il lock: le letture vedono sempre uno stato coerente
perché il salvataggio è atomico (tmp + fsync + rename, vedi storage.py).
"""
import fcntl
import os
import threading
import time
from contextlib import contextmanager

from . import paths

_LOCK_SCOPE = "op-mutate"
_TIMEOUT = 20.0          # timeout acquisizione mutazioni
_RETRY = 0.05

_local = threading.local()


class OpLock:
    """Acquisisce il lock globale di mutazione. Rientrante per thread."""

    def __enter__(self):
        r = getattr(_local, "refcount", 0)
        self.outermost = r == 0
        if r > 0:
            _local.refcount = r + 1
            return self
        paths.ensure_dirs()
        lock_dir = os.path.join(paths.VAR, "locks")
        os.makedirs(lock_dir, exist_ok=True, mode=0o750)
        lock_path = os.path.join(lock_dir, _LOCK_SCOPE + ".lock")
        fh = open(lock_path, "w")
        try:
            os.fchmod(fh.fileno(), 0o600)  # F-008: lock file mai world-readable
        except OSError:
            pass
        deadline = time.time() + _TIMEOUT
        while True:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.time() >= deadline:
                    fh.close()
                    raise RuntimeError(
                        "timeout lock di mutazione: operazione concorrente "
                        "in corso (ritentare)")
                time.sleep(_RETRY)
        self._fh = fh
        _local.refcount = 1
        return self

    def __exit__(self, *args):
        r = getattr(_local, "refcount", 0) - 1
        _local.refcount = max(0, r)
        if r <= 0:
            fh = getattr(self, "_fh", None)
            if fh is not None:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                finally:
                    fh.close()
                    self._fh = None
        return False


@contextmanager
def locked_store():
    """Store con lock di mutazione e ricaricamento dallo stato reale del disco.

    Il reload avviene SOLO all'acquisizione più esterna: le chiamate annidate
    mantengono le modifiche in corso del chiamante."""
    from .storage import get_store
    lock = OpLock()
    with lock:
        st = get_store()
        if lock.outermost:
            st.reload()
        yield st
