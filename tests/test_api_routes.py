#!/usr/bin/env python3
"""Regressione rotte API: nessuna rotta POST wildcard deve oscurare le
rotte specifiche delle istanze (clone, backups, auth/migrate, azioni).

Eseguito con il python del venv del manager (serve fastapi per importare
prm.api). Se il venv non esiste, lo script esce 77 (skippato)."""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("PRM_HOME", tempfile.mkdtemp(prefix="prm-api-test-"))
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))

try:
    from prm.api import app
except ImportError:
    print("[skip] fastapi non disponibile in questo interprete")
    sys.exit(77)

paths = {}
for r in app.routes:
    methods = getattr(r, "methods", None)
    if not methods:
        continue
    for m in sorted(methods):
        paths.setdefault(m, []).append(r.path)

required = {
    "POST": ["/api/v1/instances/{name}/start",
             "/api/v1/instances/{name}/stop",
             "/api/v1/instances/{name}/restart",
             "/api/v1/instances/{name}/enable",
             "/api/v1/instances/{name}/disable",
             "/api/v1/instances/{name}/clone",
             "/api/v1/instances/{name}/backups",
             "/api/v1/instances/{name}/backups/{bid}/restore",
             "/api/v1/instances/{name}/auth/migrate"],
    "GET": ["/api/v1/instances/{name}/backups",
            "/api/v1/instances/{name}/backups/{bid}/preview"],
}
failures = 0
for method, routes in required.items():
    for route in routes:
        if route not in paths.get(method, []):
            print(f"[FAIL] rotta mancante: {method} {route}")
            failures += 1

# nessuna wildcard POST {name}/{action} che oscura le rotte specifiche
for p in paths.get("POST", []):
    if p.endswith("/{action}") or p.endswith("/{action}/"):
        print(f"[FAIL] rotta POST wildcard presente (shadowing): {p}")
        failures += 1

if failures:
    sys.exit(1)
print(f"[OK] rotte API: {len(paths.get('POST', []))} POST, "
      f"{len(paths.get('GET', []))} GET, nessuno shadowing wildcard")
