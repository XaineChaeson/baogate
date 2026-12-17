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
        stack.enter_context(patch.object(cli, "enrollment_account",
                           return_value=dict(user="baogate",uid=1001,home="/home/baogate")))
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
        with patch.object(cli.platform, "system", return_value="Linux"):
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

    def test_attach_to_imported_host_is_explicit_and_preserves_grants(self):
        self.bootstrap()
        host_id = "9" * 32
        with self.server.app.app_context(), self.server.db() as con:
            con.execute("""INSERT INTO devices(id,name,mode,platform,status,address,port,host_key,
                           principal,user,ca,aliases,imported,created)
                           VALUES(?,'storage','target','Linux','active','192.0.2.41',22,?,
                                  'existing-storage','operator',?,'[]',1,?)""",
                        (host_id, self.host, cli.public(self.ca.public_key()), self.server.now()))
        laptop = self.enroll("laptop")
        self.api("devices/" + laptop["id"] + "/approve", {"targets": [host_id]})
        with patch.object(cli, "local_host_key", return_value=cli.public(ed().public_key())):
            target = self.enroll("testhost", True)
        self.api("devices/" + target["id"] + "/approve")
        self.run_cli("testhost", "join", "--wait", "0")
        with patch.object(cli.platform, "system", return_value="Linux"), \
                patch.object(cli, "host_public_key", return_value=self.host):
            self.run_cli("local", "join", "--attach", "storage", "--wait", "0", code=2)
            config = json.loads((self.folder / "local.json").read_bytes())
            ident = config["id"]
            rows = self.get("overview")
            pending = next(d for d in rows["devices"] if d["id"] == ident)
            self.assertEqual(pending["attach_to"], host_id)
            self.assertEqual(pending["host_fingerprint"], cli.fingerprint(self.host))
            self.api("devices/" + ident + "/approve", status=409)
            with self.assertRaisesRegex(cli.Error, "403"):
                cli.targets(config)
            body = dict(revision=rows["revision"], ids=[ident], action="approve",
                        targets=[], clients=[])
            preview = self.api("batch", dict(body, preview=True))
            self.assertEqual((preview["added"], preview["removed"]), ([], []))
            self.api("batch", dict(body, confirmation=preview["confirmation"]))
            self.assertIn("target", self.run_cli("local", "join", "--wait", "0"))
            with self.assertRaisesRegex(cli.Error, "403"):
                cli.targets(config)
        self.assertEqual(cli.targets(laptop)[0]["id"], host_id)
        snapshot = self.get("overview")
        by_id = {r["id"]: r for r in snapshot["devices"]}
        self.assertNotIn(ident, by_id)
        self.assertTrue(by_id[host_id]["imported"])
        self.assertEqual(by_id[host_id]["ssh_user"], "operator")
        self.assertEqual(by_id[host_id]["mode"], "target")
        self.assertEqual(by_id[host_id]["enrolled_mode"], "client")
        self.assertTrue(by_id[host_id]["can_initiate"])
        self.assertEqual(by_id[host_id]["targets"], [])
        self.api("devices/" + host_id + "/access", {"targets": [target["id"]], "previous": []}, 409)
        body = dict(action="role", revision=snapshot["revision"], ids=[host_id], mode="both")
        preview = self.api("batch", dict(body, preview=True))
        self.api("batch", dict(body, confirmation=preview["confirmation"]))
        self.assertEqual(cli.targets(config), [])
        self.api("devices/" + host_id + "/access", {"targets": [target["id"]], "previous": []})
        self.assertIn("testhost", self.run_cli("local", "list"))
        body = dict(body, revision=self.get("overview")["revision"], mode="target")
        preview = self.api("batch", dict(body, preview=True))
        self.api("batch", dict(body, confirmation=preview["confirmation"]))
        self.assertEqual(cli.targets(laptop)[0]["id"], host_id)
        with self.assertRaisesRegex(cli.Error, "403"):
            cli.targets(config)
        self.assertIn("target", self.run_cli("local", "status"))

    def test_full_linux_registration_installs_trust_before_client_activation(self):
        self.bootstrap()
        peer = self.enroll("peer")
        self.api(f"devices/{peer['id']}/approve")
        owner = dict(user="operator", uid=1002, home="/home/operator")
        with patch.object(cli.platform, "system", return_value="Linux"), \
                patch.object(cli, "enrollment_account", return_value=owner):
            self.run_cli("node", "join", "--name", "node", "--mode", "client", "--address", "192.0.2.9",
                         "--user", "operator", "--wait", "0", code=2)
            config = json.loads((self.folder / "node.json").read_bytes())
            ident = config["id"]
            row = next(d for d in self.get("overview")["devices"] if d["id"] == ident)
            self.assertEqual((row["mode"], row["enrolled_mode"], row["ssh_user"]), ("client", "client", "operator"))
            self.assertTrue(row["can_initiate"] and row["can_receive"])
            self.api(f"devices/{ident}/approve", {"clients": [peer["id"]]}, 400)
            self.api(f"devices/{ident}/approve")
            reply = cli.request(config, {"op": "status"})
            self.assertEqual(reply["status"], "installing")
            self.assertEqual(reply["trust"]["user"], "operator")
            self.account.assert_not_called()
            with self.assertRaisesRegex(cli.Error, "403"):
                cli.targets(config)
            self.run_cli("node", "join", "--wait", "0")
            self.account.assert_called_once()
        status = cli.request(config, {"op": "status"})
        self.assertEqual((status["status"], status["mode"], status["role"]), ("active", "client", "client"))
        self.assertEqual(cli.targets(config), [])
        access = f"devices/{peer['id']}/access"
        self.api(access, {"targets": [ident], "previous": []}, 409)
        self.assertEqual(cli.targets(peer), [])
        body = dict(action="role", ids=[ident], mode="both", revision=self.get("overview")["revision"])
        preview = self.api("batch", dict(body, preview=True))
        self.api("batch", dict(body, confirmation=preview["confirmation"]))
        self.assertEqual(cli.targets(peer), [])
        self.api(access, {"targets": [ident], "previous": []})
        self.assertEqual(cli.targets(peer)[0]["user"], "operator")
        status = cli.request(config, {"op": "status"})
        self.assertEqual((status["mode"], status["role"]), ("client", "both"))

    def test_full_client_join_requires_linux_and_all_ssh_fields(self):
        self.bootstrap()
        body = dict(op="join", name="node", mode="client", address="192.0.2.10", port=22,
                    user="operator", host_key=self.host, platform="Linux")
        variants = [{k: v for k, v in body.items() if k != field}
                    for field in ("address", "port", "user", "host_key")]
        variants += [dict(body, platform="Windows"), dict(body, user=None)]
        for invalid in variants:
            config = dict(server=ORIGIN, join=invalid, **cli.identity())
            with self.assertRaisesRegex(cli.Error, "400"):
                cli.request(config, invalid)
        self.assertEqual(self.get("overview")["devices"], [])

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
