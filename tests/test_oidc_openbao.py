"""End-to-end Flask OIDC callbacks against a disposable local OpenBao 2.7.3.

Opt in with BAOGATE_TEST_BAO pointing to a trusted binary. The HTTPS issuer
name is synthetic. All OpenBao connections go to the loopback TLS listener.
"""
import base64
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qsl, urlencode, urlsplit


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://gate.example.org"
PUBLIC = "https://bao.example.org"
BASE = "identity/oidc/provider/baogate"
ISSUER = PUBLIC + "/v1/" + BASE
UI = "/ui/vault/" + BASE + "/authorize"
CALLBACK = "/api/oidc/callback"


def challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


@unittest.skipUnless(os.environ.get("BAOGATE_TEST_BAO"), "Local OpenBao binary not selected")
class OIDCIntegration(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(sys, "path", [str(ROOT), str(ROOT / "tests"), *sys.path]))
        import test_issuer_openbao as lab

        self.root = stack.enter_context(lab.loopback())
        self.assertEqual(self.root.host, "127.0.0.1")
        connection = socket.create_connection

        def local_only(address, *args, **kwargs):
            if address != (self.root.host, self.root.port):
                raise AssertionError("Unexpected non-lab destination")
            return connection(address, *args, **kwargs)

        stack.enter_context(patch.object(socket, "create_connection", local_only))
        self.endpoint = urlsplit(os.environ["BAO_ADDR"])
        self.root.call("sys/auth/userpass", {"type": "userpass"})
        self.root.call("sys/policies/acl/oidc-owner", {"policy":
                       'path "identity/oidc/*" { capabilities = ["create","read","update"] }'})

        def user(name, policies):
            password = secrets.token_urlsafe(36)
            self.root.call("auth/userpass/users/" + name, {"password": password, "token_policies": policies})
            auth = self.root.call("auth/userpass/login/" + name, {"password": password})["auth"]
            client = lab.i.Client(os.environ["BAO_ADDR"], auth["client_token"])
            stack.callback(client.revoke)
            return client, auth["entity_id"]

        self.owner, subject = user("owner", ["oidc-owner"])
        self.other, self.other_subject = user("other", [])
        self.owner.call("identity/oidc/assignment/baogate", {"entity_ids": [subject], "group_ids": []})
        path = "identity/oidc/client/baogate"
        self.owner.call(path, {"client_type": "public", "assignments": ["baogate"],
                              "redirect_uris": [ORIGIN + CALLBACK], "id_token_ttl": 180, "access_token_ttl": 180})
        client = self.owner.call(path)["data"]
        self.assertNotIn("client_secret", client)
        self.cid = client["client_id"]
        self.owner.call(BASE, {"issuer": PUBLIC, "allowed_client_ids": [self.cid], "scopes_supported": []})
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        config = dict(url=PUBLIC, provider="baogate", client_id=self.cid, subject=subject)
        (folder / "oidc.json").write_text(json.dumps(config), encoding="ascii")
        with patch.dict(os.environ, BAOGATE_ORIGIN=ORIGIN, BAOGATE_LOGIN="oidc", BAOGATE_PROXY="",
                        BAOGATE_CONFIG=str(folder), BAOGATE_DATA=str(folder / "state")):
            spec = importlib.util.spec_from_file_location("lab_server", ROOT / "server.py")
            self.server = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.server)
        self.server.app.config.update(TESTING=True)
        # Route only the back-channel connection to the loopback certificate.
        # Token exchange, JWKS, signature and full issuer checks all run unchanged.
        self.server.OIDC.url = self.endpoint
        self.assertEqual(self.server.OIDC.issuer, ISSUER)
        self.browser = self.server.app.test_client()

    def get(self, path):
        return self.browser.get(path, base_url=ORIGIN)

    def post(self, path, csrf=None):
        headers = {"Origin": ORIGIN}
        if csrf:
            headers["X-CSRF-Token"] = csrf
        return self.browser.post(path, json={}, headers=headers, base_url=ORIGIN)

    def provider(self, path, user=None, data=None):
        headers = {}
        if user:
            headers["X-Vault-Token"] = user.token
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn = http.client.HTTPSConnection(self.endpoint.hostname, self.endpoint.port,
                                           timeout=6, context=ssl.create_default_context())
        try:
            conn.request("POST" if data else "GET", path, urlencode(data) if data else None, headers)
            response = conn.getresponse()
            raw = response.read(131073)
            return response.status, (raw if path.startswith("/ui/") else json.loads(raw))
        finally:
            conn.close()

    def start(self):
        session = self.get("/api/session").get_json()
        self.assertFalse(session["authenticated"] or session["setup"])
        self.assertEqual(session["login_method"], "oidc")
        response = self.post("/api/oidc/start")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(all(attr in response.headers["Set-Cookie"] for attr in
                            ("HttpOnly", "Secure", "SameSite=Lax")))
        url = response.get_json()["url"]
        self.assertEqual(url.split("?")[0], PUBLIC + UI)
        query = dict(parse_qsl(urlsplit(url).query))
        self.assertEqual(query["redirect_uri"], ORIGIN + CALLBACK)
        self.assertEqual(query["code_challenge_method"], "S256")
        self.assertEqual(query["scope"], "openid")
        self.assertEqual(query["response_type"], "code")
        cookie = self.browser.get_cookie(self.server.PKCE, domain=urlsplit(ORIGIN).hostname)
        self.assertTrue(challenge(cookie.value) == query["code_challenge"])
        self.assertTrue("code_verifier" not in query and "client_secret" not in query)
        return query, cookie.value

    def authorize(self, query, user=None):
        # Emulate the UI's authenticated GET. No interactive browser or real account.
        return self.provider("/v1/" + BASE + "/authorize?" + urlencode(query), user or self.owner)

    def callback(self, result, success=False):
        response = self.get(CALLBACK + "?" + urlencode(result))
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.location, "/" if success else "/?login=failed")
        session = self.get("/api/session").get_json()
        self.assertEqual(session["authenticated"], success)
        self.assertEqual(self.get("/api/overview").status_code, 200 if success else 401)
        return session

    def test_login_and_logout(self):
        status, doc = self.provider("/v1/" + BASE + "/.well-known/openid-configuration")
        self.assertEqual(status, 200)
        self.assertEqual(doc["issuer"], ISSUER)
        self.assertEqual(doc["authorization_endpoint"], PUBLIC + UI)
        self.assertEqual(doc["token_endpoint"], ISSUER + "/token")
        self.assertEqual(doc["jwks_uri"], ISSUER + "/.well-known/keys")
        query, verifier = self.start()
        self.assertEqual(self.post("/api/setup/options").status_code, 404)
        self.assertEqual(self.post("/api/login/options").status_code, 404)
        status, page = self.provider(UI + "?" + urlencode(query))
        self.assertTrue(status == 200 and b"<html" in page.lower())
        status, result = self.authorize(query)
        self.assertTrue(status == 200 and result["state"] == query["state"] and result["code"])
        session = self.callback(result, success=True)
        self.assertTrue(0 < session["expires_in"] <= 1800)
        self.assertEqual(self.post("/api/logout").status_code, 403)
        self.assertEqual(self.post("/api/logout", session["csrf"]).status_code, 200)
        self.callback(result)
        status, error = self.provider("/v1/" + BASE + "/token", data={
            "grant_type": "authorization_code", "client_id": self.cid, "redirect_uri": ORIGIN + CALLBACK,
            "code": result["code"], "code_verifier": verifier})
        self.assertEqual(status, 400)
        self.assertEqual(error["error"], "invalid_grant")

    def test_assignment_and_pkce(self):
        query, _ = self.start()
        status, result = self.authorize(query, self.other)
        self.assertEqual((status, result.get("error")), (400, "access_denied"))
        self.callback(result)
        status, error = self.authorize({k: v for k, v in query.items() if not k.startswith("code_challenge")})
        self.assertEqual((status, error.get("error")), (400, "invalid_request"))
        status, result = self.authorize(dict(query, code_challenge=challenge(secrets.token_urlsafe(48))))
        self.assertEqual(status, 200)
        self.callback(result)

    def test_signed_wrong_subject_nonce_issuer_and_state(self):
        for change in ("subject", "nonce", "issuer", "state"):
            with self.subTest(change=change):
                query, _ = self.start()
                if change == "nonce":
                    query["nonce"] = secrets.token_urlsafe(32)
                status, result = self.authorize(query)
                self.assertEqual(status, 200)
                if change == "state":
                    result["state"] = secrets.token_urlsafe(32)
                with contextlib.ExitStack() as stack:
                    if change == "subject":
                        stack.enter_context(patch.object(self.server.OIDC, "subject", self.other_subject))
                    if change == "issuer":
                        stack.enter_context(patch.object(self.server.OIDC, "issuer", ISSUER + "-wrong"))
                    self.callback(result)


if __name__ == "__main__":
    unittest.main()
