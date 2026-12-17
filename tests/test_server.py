"""Offline Flask integration with a synthetic UV passkey, device keys and SSH CA."""
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import Mock, patch

import cbor2
from cryptography.hazmat.primitives import hashes, serialization as fmt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

ROOT = Path(__file__).resolve().parents[1]
HOST = "gateway.example.org"
ORIGIN = "https://" + HOST


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


cli = module("test_device_client", "client/baogate.py")


def sha(data):
    return hashlib.sha256(data).digest()


def url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def ed():
    return ed25519.Ed25519PrivateKey.generate()


class Passkey:
    """Minimal ES256 authenticator producing actual WebAuthn binary messages."""
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.kid = secrets.token_bytes(32)
        self.counter = 0

    def answer(self, options, setup, uv=True, origin=ORIGIN):
        challenge = options["challenge"]
        client = json.dumps({"type": "webauthn.create" if setup else "webauthn.get",
                             "origin": origin, "challenge": challenge, "crossOrigin": False}).encode()
        rp = options["rp"]["id"] if setup else options["rpId"]
        if rp != HOST:
            raise AssertionError("Unexpected RP ID")
        flags = 1 | (4 if uv else 0) | (64 if setup else 0)
        self.counter += 1
        data = sha(rp.encode()) + bytes([flags]) + self.counter.to_bytes(4, "big")
        response = {"clientDataJSON": url(client)}
        if setup:
            point = self.key.public_key().public_numbers()
            cose = {1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32, "big"), -3: point.y.to_bytes(32, "big")}
            data += bytes(16) + len(self.kid).to_bytes(2, "big") + self.kid + cbor2.dumps(cose)
            response["attestationObject"] = url(cbor2.dumps({"fmt": "none", "authData": data, "attStmt": {}}))
        else:
            response["authenticatorData"] = url(data)
            response["signature"] = url(self.key.sign(data + sha(client), ec.ECDSA(hashes.SHA256())))
        return dict(id=url(self.kid), rawId=url(self.kid), type="public-key", response=response)


class BrokerTest(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.code = secrets.token_urlsafe(32)
        self.ca = ed()
        self.host = cli.public(ed().public_key())
        self.passkey = Passkey()
        self.csrf = ""
        self.issuer = types.ModuleType("issuer")
        self.issuer.ready = lambda: True
        self.issuer.sign = Mock(side_effect=self.issue)
        config = self.folder / "config"
        config.mkdir()
        (config / "ca.pub").write_text(cli.public(self.ca.public_key()), encoding="ascii")
        (config / "bootstrap.sha256").write_text(sha(self.code.encode()).hex(), encoding="ascii")
        with patch.dict(os.environ, BAOGATE_ORIGIN=ORIGIN, BAOGATE_CONFIG=str(config),
                        BAOGATE_DATA=str(self.folder / "state"), BAOGATE_PROXY=""):
            with patch.dict(sys.modules, issuer=self.issuer):
                self.server = module("test_broker", "server.py")
        self.server.app.config.update(TESTING=True)
        self.browser = self.server.app.test_client()
        self.device = self.server.app.test_client(use_cookies=False)
        self.account = stack.enter_context(patch.object(cli, "target_account", side_effect=self.install))
        self.ssh = stack.enter_context(patch.object(cli.subprocess, "run", side_effect=self.doctor))
        stack.enter_context(patch.object(cli.subprocess, "call", side_effect=AssertionError("Unexpected command")))
        stack.enter_context(patch.object(cli, "post", side_effect=self.bridge))
        stack.enter_context(patch.object(cli, "local_host_key", return_value=self.host))
        stack.enter_context(patch.object(cli, "windows", side_effect=AssertionError("Unexpected key store use")))
        stack.enter_context(patch.dict(os.environ, BAOGATE_URL=ORIGIN))
        # Exercise the portable software signing path on all test platforms.
        identity, sign = cli.identity, cli.sign

        def portable(fn):
            def call(*args, **kwargs):
                with patch.object(cli, "os", types.SimpleNamespace(name="posix")):
                    return fn(*args, **kwargs)
            return call

        stack.enter_context(patch.object(cli, "identity", side_effect=portable(identity)))
        stack.enter_context(patch.object(cli, "sign", side_effect=portable(sign)))

    def issue(self, principal, key, legacy):
        self.assertFalse(legacy)
        self.assertEqual(principal, "baogate-" + self.target["id"])
        now = int(time.time())
        cert = (fmt.SSHCertificateBuilder().public_key(fmt.load_ssh_public_key(key.encode()))
                .type(fmt.SSHCertificateType.USER).valid_principals([principal.encode()])
                .valid_after(now - 15).valid_before(now + 300).add_extension(b"permit-pty", b"")
                .sign(self.ca))
        return cert.public_bytes().decode("ascii")

    def install(self, config, path, trust):
        line = cli.trust_line(config, trust)
        self.assertIn(cli.public(self.ca.public_key()).encode(), line)
        self.assertIn(b'restrict,pty,cert-authority,principals="baogate-', line)

    def doctor(self, argv, **kwargs):
        self.assertEqual(argv[1:3], ["-F", "none"])
        self.assertIn("StrictHostKeyChecking=yes", argv)
        folder = Path(argv[argv.index("-i") + 1]).parent
        self.assertIn(self.host, (folder / "hosts").read_text())
        self.assertTrue((folder / "key-cert.pub").is_file())
        return types.SimpleNamespace(returncode=0, stdout="baogate\n1001\nbaogate\n")

    def bridge(self, server, path, body):
        self.assertEqual(server, ORIGIN)
        response = self.device.post("/v1/" + path, base_url=ORIGIN, json=body)
        if response.status_code != 200:
            raise cli.Error("HTTP %d" % response.status_code)
        return response.get_json()

    def get(self, path, status=200):
        response = self.browser.get("/api/" + path, base_url=ORIGIN)
        self.assertEqual(response.status_code, status, path)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        return response.get_json()

    def api(self, path, body=None, status=200, origin=ORIGIN, csrf=True):
        headers = {"Origin": origin}
        if csrf:
            headers["X-CSRF-Token"] = self.csrf
        response = self.browser.post("/api/" + path, base_url=ORIGIN, json=body or {}, headers=headers)
        self.assertEqual(response.status_code, status, path)
        return response.get_json()

    def ceremony(self, setup=False, valid=True, **kwargs):
        purpose = "setup" if setup else "login"
        options = self.api(purpose + "/options", {"code": self.code} if setup else {})
        payload = dict(flow=options["flow"], credential=self.passkey.answer(options["options"], setup, **kwargs))
        self.api(purpose + "/verify", payload, 200 if valid else 403)
        self.api(purpose + "/verify", payload, 403)
        info = self.get("session")
        self.assertEqual(info["authenticated"], valid)
        self.csrf = info["csrf"]

    def bootstrap(self):
        self.assertTrue(self.get("session")["setup"])
        self.ceremony(setup=True)
        self.api("logout")
        self.assertFalse(self.get("session")["authenticated"])
        self.ceremony()

    def run_cli(self, name, *args, code=0):
        path = self.folder / (name + ".json")
        stream = io.StringIO()
        with patch.object(cli, "private_path", return_value=path), contextlib.redirect_stdout(stream):
            self.assertEqual(cli.main(list(args)), code)
        return stream.getvalue()

    def enroll(self, name, target=False):
        extra = ["--mode", "target", "--address", "192.0.2.20"] if target else []
        self.run_cli(name, "join", "--name", name, "--wait", "0", *extra, code=2)
        return json.loads((self.folder / (name + ".json")).read_bytes())

    def test_passkey_origin_uv_replay_and_csrf(self):
        self.get("overview", 401)
        self.get("session")
        self.api("setup/options", {"code": "incorrect"}, 403)
        self.api("setup/options", {"code": self.code}, 403, origin="https://wrong.example.org")
        self.ceremony(setup=True, valid=False, uv=False)
        self.ceremony(setup=True)
        self.api("setup/options", {"code": self.code}, 409)
        self.api("logout", status=403, csrf=False)
        self.api("logout")
        self.ceremony(valid=False, uv=False)
        self.ceremony(valid=False, origin="https://wrong.example.org")
        self.ceremony()
        self.get("overview")
        self.api("logout")
        self.get("overview", 401)

    def test_device_challenge_replay_and_tamper(self):
        client = self.enroll("laptop")
        key = client["key"]
        body = {"op": "status"}
        for tamper in (False, True):
            nonce = self.bridge(ORIGIN, "challenge", {"key": key})["nonce"]
            message = dict(key=key, nonce=nonce, body=body, signature=cli.sign(client, cli.signing_input(nonce, body)))
            if tamper:
                message["body"] = {"op": "list"}
            result = self.device.post("/v1/device", base_url=ORIGIN, json=message)
            self.assertEqual(result.status_code, 403 if tamper else 200)
            message["body"] = body
            replay = self.device.post("/v1/device", base_url=ORIGIN, json=message)
            self.assertEqual(replay.status_code, 403)

    def test_approval_signing_and_revocation(self):
        self.bootstrap()
        client = self.enroll("laptop")
        self.target = self.enroll("builder", target=True)
        cid, tid = client["id"], self.target["id"]
        devices = {r["id"]: r for r in self.get("overview")["devices"]}
        self.assertEqual(devices[cid]["fingerprint"], cli.fingerprint(client["key"]))
        self.assertEqual(devices[tid]["host_fingerprint"], cli.fingerprint(self.host))
        self.assertEqual(devices[cid]["status"], "pending")
        with self.assertRaisesRegex(cli.Error, "403"):
            cli.targets(client)
        action = "devices/" + cid + "/"
        target = "devices/" + tid + "/"
        self.api(action + "approve", status=403, csrf=False)
        self.api(action + "approve", status=403, origin="https://other.example.org")
        self.api(action + "approve", {"targets": [tid]}, 409)
        self.api(action + "approve")
        self.assertEqual(cli.targets(client), [])
        self.api(target + "approve", {"clients": [cid]})
        self.assertEqual(cli.targets(client), [])
        self.run_cli("builder", "status")
        self.account.assert_not_called()
        self.run_cli("builder", "join", "--wait", "0")
        self.account.assert_called_once()
        self.assertIn("builder", self.run_cli("laptop", "list"))
        self.assertIn("Verified builder", self.run_cli("laptop", "doctor", "builder"))
        self.assertEqual(self.issuer.sign.call_count, 1)
        self.ssh.assert_called_once()

        def must_deny():
            with self.assertRaisesRegex(cli.Error, "403"):
                cli.request(client, dict(op="sign", target=tid, public_key=cli.public(ed().public_key())))
            self.assertEqual(self.issuer.sign.call_count, 1)

        self.api(action + "access", {"targets": [],"previous":[tid]})
        self.assertEqual(cli.targets(client), [])
        must_deny()
        self.api(action + "access", {"targets": [tid],"previous":[tid]},409)
        self.api(action + "access", {"targets": [tid],"previous":[]})
        self.assertEqual(len(cli.targets(client)), 1)
        self.api(target + "revoke")
        self.assertEqual(cli.targets(client), [])
        must_deny()
        self.api(action + "revoke")
        self.assertIn("revoked", self.run_cli("laptop", "status"))
        must_deny()
        self.assertIn("sign", {event["action"] for event in self.get("overview")["events"]})

    def test_expired_application_requires_explicit_join(self):
        self.bootstrap()
        client = self.enroll("stale")
        action = "devices/" + client["id"] + "/approve"
        with patch.object(self.server, "now", return_value=self.server.now() + 86401):
            self.ceremony()
            self.assertIn("pending", self.run_cli("stale", "status"))
            self.api(action, status=409)
            self.run_cli("stale", "join", "--wait", "0", code=2)
            self.api(action)
            self.assertIn("active", self.run_cli("stale", "status"))


if __name__ == "__main__":
    unittest.main()
