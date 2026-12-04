#!/usr/bin/env python3
"""Test di concorrenza reale interprocesso per lo store del manager.

Lancia N processi separati che, in parallelo, eseguono un ciclo
leggi-modifica-scrivi sotto il lock di mutazione (prm.lock.locked_store):
al termine OGNI modifica valida deve essere presente (nessun lost update).
Il test usa SOLO un PRM_HOME temporaneo isolato.
"""
import multiprocessing
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = tempfile.mkdtemp(prefix="prm-conc-")

N_WORKERS = 6
N_WRITES = 25

WORKER = r"""
import os, sys
sys.path.insert(0, {backend!r})
os.environ["PRM_HOME"] = {home!r}
from prm import lock
from prm.storage import get_store

with lock.locked_store() as st:
    # ciclo leggi-modifica-scrivi: ogni worker aggiunge una voce univoca
    data = st.data.setdefault("concurrency", {{}})
    for i in range({n_writes}):
        key = "{worker}-" + str(i)
        data[key] = 1
    st.save()
"""


def run_worker(idx):
    code = WORKER.format(backend=os.path.join(ROOT, "payload", "backend"),
                         home=HOME, worker=f"w{idx}", n_writes=N_WRITES)
    return subprocess.run([sys.executable, "-c", code],
                          capture_output=True, text=True)


def main():
    procs = [multiprocessing.Process(target=run_worker, args=(i,))
             for i in range(N_WORKERS)]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    for i, p in enumerate(procs):
        if p.exitcode != 0:
            print(f"[FAIL] worker {i}: exit {p.exitcode}")
            sys.exit(1)

    # verifica: nessuna modifica valida persa
    import json
    store_path = os.path.join(HOME, "var", "store.json")
    with open(store_path) as f:
        data = json.load(f)
    got = data.get("concurrency", {})
    expected = N_WORKERS * N_WRITES
    if len(got) != expected:
        print(f"[FAIL] aggiornamenti persi: {len(got)}/{expected} "
              f"(persi {expected - len(got)})")
        sys.exit(1)
    # nessun file temporaneo residuo
    leftovers = [f for f in os.listdir(os.path.join(HOME, "var"))
                 if f.endswith(".tmp")]
    if leftovers:
        print(f"[FAIL] file temporanei residui: {leftovers}")
        sys.exit(1)
    print(f"[OK] concorrenza interprocesso: {expected}/{expected} "
          f"aggiornamenti preservati da {N_WORKERS} processi")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(HOME, ignore_errors=True)
