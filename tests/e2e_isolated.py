#!/usr/bin/env python3
"""E2E isolato fase 3 — flusso reale su istanze Redis dedicate.

Testa il BACKEND NUOVO (dal repository) con un PRM_HOME temporaneo e due
istanze isolate (e2e-phase3-a / e2e-phase3-b): creazione, configurazione,
autenticazione, ACL, workload binding (vmid fittizio), metriche, log,
backup/restore RDB, modifica config, requirepass hot+rollback, clone,
restart/persistenza, eliminazione controllata.

NON tocca l'istanza di produzione 'cache-test' né il firewall PVE reale.
Le istanze vengono SEMPRE rimosse a fine test (anche in caso di errore).
"""
import json
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = tempfile.mkdtemp(prefix="prm-e2e-home-")
os.environ["PRM_HOME"] = HOME
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))

from prm import acl as A
from prm import backup as B
from prm import caps as C
from prm import change as CH
from prm import instances as I
from prm import metrics as M
from prm import validate as V
from prm import workloads as W
from prm.storage import get_store

NAMES = ["e2e-phase3-a", "e2e-phase3-b"]
results = []


def step(name, fn):
    t0 = time.time()
    try:
        out = fn()
        results.append((name, True, out))
        print(f"[OK]   {name} ({time.time() - t0:.1f}s)")
        return out
    except Exception as e:
        results.append((name, False, str(e)))
        print(f"[FAIL] {name}: {e}")
        raise


def cleanup_artifacts():
    """Rimuove le rollback-copy lasciate dai restore in loco (artefatti E2E)."""
    for n in NAMES:
        for d in glob.glob(f"/var/lib/pve-redis/{n}.restore-bak-*"):
            shutil.rmtree(d, ignore_errors=True)
            print(f"[cleanup] artefatto rimosso: {d}")


def cleanup():
    st = get_store()
    for n in NAMES:
        if n in st.data["instances"]:
            try:
                I.delete_instance(n, keep_data=False)
                print(f"[cleanup] istanza '{n}' rimossa")
            except Exception as e:
                print(f"[cleanup] '{n}': {e}")
    cleanup_artifacts()


def cli(port, pw, *args):
    cmd = ["redis-cli", "-p", str(port)] + list(args)
    env = dict(os.environ)
    if pw:
        env["REDISCLI_AUTH"] = pw
    r = subprocess.run(cmd, env=env, capture_output=True, text=True,
                       timeout=15)
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def conf_pw(name):
    inst = I.get_instance(name)
    return I._instance_password(inst)


def main():
    try:
        # 0. capacità della versione Redis installata (come in produzione)
        step("calibrazione capacità Redis", lambda: C.calibrate(
            shutil.which("redis-server"))["redis_version"])

        # 1. creazione istanza isolata A
        step("creazione istanza A", lambda: I.create_instance(
            {"name": NAMES[0], "description": "e2e fase 3"},
            start=True, enable=True))
        pwa = step("password default generata per A", lambda: conf_pw(NAMES[0]))
        assert pwa, "requirepass assente"

        # 2. autenticazione: senza password -> NOAUTH, con password -> PONG
        def auth_checks():
            rc, out, _ = cli(I.get_instance(NAMES[0])["port"], None, "PING")
            assert rc != 0 or out != "PONG", "accesso senza password consentito!"
            rc2, out2, _ = cli(I.get_instance(NAMES[0])["port"], pwa, "PING")
            assert out2 == "PONG", f"PING autenticato fallito: {out2}"
            # ACL: default mai nopass
            rc3, out3, _ = cli(I.get_instance(NAMES[0])["port"], pwa, "ACL", "LIST")
            assert "nopass" not in out3, f"default nopass: {out3}"
            return {"noauth": out, "auth": out2}
        step("autenticazione default (NOAUTH/PONG, mai nopass)", auth_checks)

        # 3. ACL utente applicativo con privilegi minimi
        def acl_flow():
            # password di test generata a runtime (mai una costante nel repo)
            app1_pw = "t" + __import__("secrets").token_hex(16)
            A.upsert_user(NAMES[0], {"name": "app1", "on": True,
                                     "password": app1_pw,
                                     "keys": ["app:*"], "channels": [],
                                     "commands": "+@all -@admin -@dangerous"})
            A.apply_acl(NAMES[0])
            rc, out, _ = cli(I.get_instance(NAMES[0])["port"], None, "ACL", "WHOAMI")
            users = A.effective_users(NAMES[0])
            names = [u["name"] for u in users]
            assert "app1" in names, f"utente app1 assente: {names}"
            # accesso come app1 limitato alle chiavi app:*
            port = I.get_instance(NAMES[0])["port"]
            env = dict(os.environ)
            env["REDISCLI_AUTH"] = app1_pw
            r = subprocess.run(["redis-cli", "-p", str(port), "--user", "app1",
                                "SET", "app:k1", "v1"], env=env,
                               capture_output=True, text=True)
            assert r.stdout.strip() == "OK", f"SET nel pattern fallito: {r.stdout} {r.stderr}"
            r = subprocess.run(["redis-cli", "-p", str(port), "--user", "app1",
                                "SET", "other:k", "v"], env=env,
                               capture_output=True, text=True)
            # redis-cli esce 0 anche su errore comando: si verifica l'OUTPUT
            denied = "NOPERM" in (r.stderr + r.stdout).upper()
            assert denied, ("l'utente app1 scrive fuori dal pattern: "
                            f"stdout={r.stdout!r} stderr={r.stderr!r}")
            return {"users": names}
        step("ACL applicativo (privilegi minimi)", acl_flow)

        # 4. binding workload (vmid fittizio, nessuna VM reale)
        def workload_flow():
            W.set_workload("99999", {"instance": NAMES[0], "keys": ["t:99999:*"]})
            b = W.get_workload("99999")
            assert b and b["instance"] == NAMES[0]
            # revoca
            W.unset_workload("99999")
            assert W.get_workload("99999") is None
            users = [u["name"] for u in A.list_users(NAMES[0])]
            assert "w99999" not in users, "utente workload non revocato"
            return {"binding": "ok", "revoked": True}
        step("workload binding + revoca (atomico)", workload_flow)

        # 5. metriche e log
        def metrics_flow():
            M.init_db()
            M.collect()
            ov = M.overview()
            names = [m["name"] for m in ov]
            assert NAMES[0] in names, f"overview senza {NAMES[0]}: {names}"
            series = M.query(NAMES[0], "hour")
            assert series["instance"] == NAMES[0]
            log = I.journal(NAMES[0], 50)
            assert len(log) > 0
            return {"overview_names": names, "points": len(series["points"])}
        step("metriche + log", metrics_flow)

        # 6. modifica config: maxmemory a caldo (staging -> apply)
        def config_flow():
            ch = CH.stage_config(NAMES[0], {"directives": {"maxmemory": "128mb"}},
                                 actor="e2e", comment="e2e maxmemory")
            assert ch["validation"]["ok"], ch["validation"]
            applied = CH.apply_change(ch["id"], allow_restart=True, actor="e2e")
            assert applied["status"] == "applied"
            active = I.live_config(NAMES[0])
            assert active.get("maxmemory") == str(128 * 1024 * 1024), active.get("maxmemory")
            return {"change": ch["id"], "maxmemory": active.get("maxmemory")}
        step("config: maxmemory 128mb staging+apply", config_flow)

        # 7. requirepass hot change + rollback (A04)
        def requirepass_flow():
            old_pw = conf_pw(NAMES[0])
            new_pw = "e2e-newpass-123"
            ch = CH.stage_config(NAMES[0], {"directives": {"requirepass": new_pw}},
                                 actor="e2e", comment="rotazione password")
            CH.apply_change(ch["id"], allow_restart=True, actor="e2e")
            # vecchia password NON deve più funzionare
            rc, out, _ = cli(I.get_instance(NAMES[0])["port"], old_pw, "PING")
            assert out != "PONG", "vecchia password ancora valida"
            rc2, out2, _ = cli(I.get_instance(NAMES[0])["port"], new_pw, "PING")
            assert out2 == "PONG", f"nuova password non valida: {out2}"
            # rollback: la password torna quella precedente
            CH.rollback_change(ch["id"], actor="e2e")
            rc3, out3, _ = cli(I.get_instance(NAMES[0])["port"], old_pw, "PING")
            assert out3 == "PONG", f"rollback password fallito: {out3}"
            return {"rotated": True, "rolled_back": True}
        step("requirepass hot change + rollback", requirepass_flow)

        # 8. persistenza dati
        def persistence_flow():
            pwa = conf_pw(NAMES[0])
            cli(I.get_instance(NAMES[0])["port"], pwa, "SET", "persist:key", "42")
            cli(I.get_instance(NAMES[0])["port"], pwa, "SAVE")
            I.control(NAMES[0], "restart")
            rc, out, _ = cli(I.get_instance(NAMES[0])["port"], pwa, "GET", "persist:key")
            assert out == "42", f"persistenza fallita: {out}"
            return {"key_survives_restart": True}
        step("persistenza dopo restart", persistence_flow)

        # 9. backup RDB + restore (dati ripristinati)
        def backup_flow():
            pwa = conf_pw(NAMES[0])
            cli(I.get_instance(NAMES[0])["port"], pwa, "SET", "bk:key", "bak")
            cli(I.get_instance(NAMES[0])["port"], pwa, "SAVE")
            bk = B.create_backup(NAMES[0], mode="rdb", comment="e2e")
            assert bk["verified"] is True
            lst = B.list_backups(NAMES[0])
            assert any(x["id"] == bk["id"] for x in lst)
            ver = B.verify_backup(NAMES[0], bk["id"])
            assert ver["ok"], ver
            # anteprima e restore in loco con conferma esplicita
            prev = B.preview_restore(NAMES[0], bk["id"])
            assert prev["integrity"]["ok"]
            cli(I.get_instance(NAMES[0])["port"], pwa, "DEL", "bk:key")
            out = B.restore_backup(NAMES[0], bk["id"], confirm=True)
            assert out["restored"] is True
            rc, val, _ = cli(I.get_instance(NAMES[0])["port"], pwa, "GET", "bk:key")
            assert val == "bak", f"restore fallito: {val}"
            return {"backup": bk["id"], "restored": True}
        step("backup RDB + restore in loco", backup_flow)

        # 10. clonazione con identità indipendenti
        def clone_flow():
            inst = I.clone_instance(NAMES[0], NAMES[1], copy_data=False)
            assert inst["name"] == NAMES[1]
            assert inst["port"] != I.get_instance(NAMES[0])["port"]
            pw_b = conf_pw(NAMES[1])
            assert pw_b and pw_b != conf_pw(NAMES[0]), "clone riusa la password sorgente"
            # aclfile indipendente
            with open(inst["conf_path"]) as f:
                ctext = f.read()
            assert inst["acl_path"] in ctext, "aclfile non riscritto"
            # ACL utenti clonati con password rigenerate
            src_app = {u["name"]: u["password"] for u in A.list_users(NAMES[0])
                       if u["name"] == "app1"}
            dst_app = {u["name"]: u["password"] for u in A.list_users(NAMES[1])
                       if u["name"] == "app1"}
            if src_app and dst_app:
                assert dst_app["app1"] != src_app["app1"], "clone riusa hash utente"
            # il clone risponde con la sua password e non con quella sorgente
            rc, out, _ = cli(inst["port"], pw_b, "PING")
            assert out == "PONG", f"clone non risponde: {out}"
            rc, out, _ = cli(inst["port"], conf_pw(NAMES[0]), "PING")
            assert out != "PONG", "clone accetta la password della sorgente"
            # il restore NON può sovrascrivere un'altra istanza (B ora esiste)
            bks = B.list_backups(NAMES[0])
            if bks:
                try:
                    B.restore_backup(NAMES[0], bks[0]["id"], target=NAMES[1],
                                     confirm=True)
                    raise AssertionError(
                        "restore su istanza esistente consentito!")
                except RuntimeError as e:
                    assert "esistente" in str(e) or "non compatibile" in str(e), e
            return {"clone_port": inst["port"], "independent": True}
        step("clonazione (ACL/credenziali indipendenti)", clone_flow)

        # 11. update: stesso valore porta ammesso + binary version
        def update_flow():
            I.update_instance(NAMES[0], {"port": I.get_instance(NAMES[0])["port"],
                                         "description": "aggiornata"})
            before = I.get_instance(NAMES[0])["version"]
            I.update_instance(NAMES[0], {"binary": "/usr/bin/redis-server"})
            after = I.get_instance(NAMES[0])["version"]
            assert after == before, f"versione non ricalcolata: {before}->{after}"
            return {"same_port_ok": True, "version": after}
        step("update: stessa porta + versione binario", update_flow)

        # 12. isolamento: A e B indipendenti (porte/unit/distinte)
        def isolation_flow():
            a, b = I.get_instance(NAMES[0]), I.get_instance(NAMES[1])
            assert a["port"] != b["port"]
            assert a["data_dir"] != b["data_dir"]
            assert a["system_user"] != b["system_user"]
            assert a["conf_dir"] != b["conf_dir"]
            return {"ports": [a["port"], b["port"]]}
        step("isolamento tra istanze", isolation_flow)

        # 13. eliminazione controllata
        step("eliminazione istanza B", lambda: I.delete_instance(NAMES[1], keep_data=False))
        step("eliminazione istanza A", lambda: I.delete_instance(NAMES[0], keep_data=False))
        assert not any(n in get_store().data["instances"] for n in NAMES)
        assert not os.path.isdir("/etc/pve-redis/e2e-phase3-a")
        assert not os.path.isdir("/etc/pve-redis/e2e-phase3-b")
        cleanup_artifacts()

        print("\n=== E2E FASE 3 COMPLETATO: %d/%d PASS ===" %
              (sum(1 for _, ok, _ in results if ok), len(results)))
        return 0
    except Exception:
        cleanup()
        print(f"\n=== E2E FASE 3 FALLITO ({len(results)} step) ===")
        for name, ok, out in results:
            print(f"  {'[OK]' if ok else '[FAIL]'} {name}: {out}")
        return 1
    finally:
        shutil.rmtree(HOME, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
