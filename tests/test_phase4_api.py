#!/usr/bin/env python3
"""Test fase 4 lato API (richiede fastapi: eseguito con il venv del manager).

- HMAC del proxy: firma valida -> principal corretto; firma errata -> rifiuto;
  formato legacy -> accettato con warning (rollout).
- boot_test da Sys.Audit -> HTTP 403 (F-006).
- _proxy_sign: formato messaggio stabile (GET|/api/v1/...|user|admin).
"""
import hashlib
import hmac as _hmac
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("PRM_HOME", tempfile.mkdtemp(prefix="prm-api4-"))
sys.path.insert(0, os.path.join(ROOT, "payload", "backend"))

try:
    from fastapi import HTTPException
    import prm.api as api_mod
    import prm.paths as paths_mod
    import prm.instances as inst_mod
except ImportError:
    print("[skip] fastapi non disponibile in questo interprete")
    sys.exit(77)


class FakeRequest:
    def __init__(self, method="GET", path="/api/v1/instances",
                 user="u@pve", admin="0", sign=None, token=None):
        self.method = method
        self.url = type("U", (), {"path": path})()
        self.client = type("C", (), {"host": "127.0.0.1"})()
        self.headers = {}
        if user:
            self.headers["x-prm-user"] = user
        if admin:
            self.headers["x-prm-admin"] = admin
        if token:
            self.headers["x-prm-token"] = token
        if sign:
            self.headers["x-prm-sign"] = sign


class TestProxyAuth(unittest.TestCase):
    def test_sign_format_stable(self):
        secret = "s3cret"
        msg = "GET|/api/v1/instances|u@pve|0"
        expected = _hmac.new(secret.encode(), msg.encode(),
                             hashlib.sha256).hexdigest()
        self.assertEqual(
            api_mod._proxy_sign(secret, FakeRequest(), "u@pve", False),
            expected)

    def test_valid_hmac_accepted_as_proxy(self):
        secret = "s3cret"
        sign = api_mod._proxy_sign(secret, FakeRequest(), "u@pve", False)
        req = FakeRequest(sign=sign, token=secret)
        with patch.object(paths_mod, "proxy_secret", return_value=secret):
            p = api_mod.require_auth(authorization=None, request=req)
        self.assertEqual(p["role"], "viewer")
        self.assertEqual(p["auth"], "pve-proxy")

    def test_valid_hmac_admin(self):
        secret = "s3cret"
        req = FakeRequest(user="root@pam", admin="1",
                          path="/api/v1/instances/x/start")
        sign = api_mod._proxy_sign(secret, req, "root@pam", True)
        req.headers["x-prm-sign"] = sign
        req.headers["x-prm-token"] = secret
        with patch.object(paths_mod, "proxy_secret", return_value=secret):
            p = api_mod.require_auth(authorization=None, request=req)
        self.assertEqual(p["role"], "admin")

    def test_wrong_signature_rejected(self):
        secret = "s3cret"
        req = FakeRequest(sign="0" * 64, token=secret)
        with patch.object(paths_mod, "proxy_secret", return_value=secret), \
             patch.object(api_mod, "authmod") as auth:
            auth.authenticate.return_value = None
            with self.assertRaises(HTTPException):
                api_mod.require_auth(authorization=None, request=req)


class TestBootTestGate(unittest.TestCase):
    def test_viewer_boot_test_forbidden(self):
        body = {"text": "requirepass t\n", "boot_test": True}
        with patch.object(inst_mod, "get_instance",
                          return_value={"name": "t", "conf_path": "/x",
                                        "version": "8.0.2",
                                        "binary": "/usr/bin/redis-server"}):
            with self.assertRaises(HTTPException) as ctx:
                api_mod.instance_config_validate("t", body,
                                                 p={"role": "viewer",
                                                    "username": "u"})
        self.assertEqual(ctx.exception.status_code, 403)

    def test_admin_boot_test_allowed(self):
        body = {"text": "requirepass t\n", "boot_test": True}
        inst = {"name": "t", "conf_path": "/dev/null", "version": "8.0.2",
                "binary": "/usr/bin/redis-server"}
        with patch.object(inst_mod, "get_instance", return_value=inst), \
             patch.object(api_mod.validate, "validate_conf",
                          return_value={"ok": True, "errors": [],
                                        "warnings": [], "notes": [],
                                        "boot_test": {"log": ""}}):
            out = api_mod.instance_config_validate(
                "t", body, p={"role": "admin", "username": "root@pam"})
        self.assertTrue(out["ok"])


if __name__ == "__main__":
    unittest.main()
