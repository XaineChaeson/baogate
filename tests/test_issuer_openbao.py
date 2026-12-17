"""Opt in with BAOGATE_TEST_BAO set to a trusted local OpenBao 2.7.3 binary.

Runs against an ephemeral loopback TLS server only. Never uses an existing vault.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    import issuer as i
    import provision as p
finally:
    sys.path.pop(0)


def public():
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()


@contextmanager
def loopback():
    executable = Path(os.environ["BAOGATE_TEST_BAO"]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as folder:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            endpoint = "127.0.0.1:%d" % sock.getsockname()[1]
        addr = "https://" + endpoint
        home = {k: folder for k in ("HOME", "USERPROFILE", "LOCALAPPDATA", "TMPDIR", "TMP", "TEMP")}
        env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "COMSPEC") if k in os.environ}
        token = secrets.token_hex(32)
        env.update(home, BAO_DEV_ROOT_TOKEN_ID=token, BAO_DISABLE_MLOCK="true", CHECKPOINT_DISABLE="1")
        command = [str(executable), "server", "-dev", "-dev-tls", "-dev-no-store-token",
                   "-dev-tls-cert-dir=" + folder, "-dev-listen-address=" + endpoint]
        process = subprocess.Popen(command, cwd=folder, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            deadline = time.monotonic() + 20
            root = i.Client(addr, token)
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("Dev server exited")
                ca = next(Path(folder).glob("*ca*.pem"), None)
                if ca:
                    with patch.dict(os.environ, BAO_ADDR=addr, BAOGATE_DATA=str(Path(folder) / "broker"),
                                    BAOGATE_LEGACY_MOUNT="previous", SSL_CERT_FILE=str(ca)):
                        try:
                            health = i.Client(addr).call("sys/health")
                        except i.Error:
                            pass
                        else:
                            if health["version"] != "2.7.3" or health["sealed"]:
                                raise RuntimeError("Unexpected dev server")
                            yield root
                            return
                time.sleep(0.1)
            raise RuntimeError("Dev server was not ready")
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=8)


def seed(root):
    root.call("sys/mounts/previous", {"type": "ssh"})
    root.call("previous/config/ca", {"generate_signing_key": True, "key_type": "ed25519"})
    hosts = {"disabled": {"state": "disabled"}}
    for n in range(1, 7):
        principal = f"previous-{n}"
        root.call("previous/roles/" + principal,
                  dict(p.SSH_TEMPLATE, allowed_users=principal, default_user=principal))
        hosts[f"host-{n}"] = dict(ip=f"192.0.2.{n}", port=22, key=public(), aliases=[f"Alias {n}"],
                                  state="active", principal=principal)
    data = dict(hosts=hosts, ca=p.ca_key(root, "previous"), retired=[])
    root.call("secret/data/registry", {"data": data})
    return data


@unittest.skipUnless(os.environ.get("BAOGATE_TEST_BAO"), "Local OpenBao binary not selected")
class Integration(unittest.TestCase):
    def test_legacy_isolation(self):
        with loopback() as root:
            registry = seed(root)
            before = root.call("secret/data/registry")["data"]
            args = root, i.public_key(), "127.0.0.1/32", "secret/data/registry", "previous", "operator"
            export = p.provision(*args)
            self.assertEqual(p.provision(*args), export)
            self.assertEqual(root.call("secret/data/registry")["data"], before)
            self.assertEqual(len(export["targets"]), 6)
            self.assertNotEqual(export["ca"], registry["ca"])
            self.assertEqual(public_fields := set(export["targets"][0]),
                             {"name", "address", "port", "user", "ca", "aliases", "principal", "host_key"})
            self.assertTrue(all(set(target) == public_fields for target in export["targets"]))
            self.assertTrue(i.ready())
            principal = "baogate-" + "a" * 32
            key = public()
            for old, subject, ca in ((False, principal, export["ca"]), (True, "previous-1", registry["ca"])):
                cert = ser.load_ssh_public_identity(i.sign(subject, key, old).encode())
                self.assertEqual(cert.signature_key().public_bytes(
                    ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode(), ca)
            with i._session() as session:
                sign = i.MOUNT + "/sign/device"
                request = dict(public_key=key, valid_principals=principal, ttl="5m", cert_type="user")
                forbidden = [("sys/mounts", None), ("secret/data/registry", None),
                             ("secret/data/registry", {"data": {"unauthorized": True}}),
                             (p.SSH_ROLE, None), (p.SSH_ROLE, {"ttl": 301}),
                             ("previous/sign/other", request), ("previous/sign/previous-1", request),
                             ("auth/token/create", {})]
                for delta in ({"cert_type": "host"}, {"ttl": "10m"}, {"extensions": {}},
                              {"valid_principals": "root"}, {"valid_principals": ""},
                              {"valid_principals": principal + ",root"},
                              {"valid_principals": [principal, "baogate-" + "b"*32]}):
                    forbidden.append((sign, dict(request, **delta)))
                for path, body in forbidden:
                    with self.assertRaises(i.HTTPError) as failure:
                        session.call(path, body)
                    self.assertEqual(failure.exception.code, 403)
            self.assertIsNone(session.token)
            with self.assertRaises(i.Error):
                p.provision(root, args[1], "127.0.0.2/32", *args[3:])
            root.call(p.ACL, method="DELETE")
            with self.assertRaises(i.Error):
                p.provision(*args)
            self.assertEqual(p.ca_key(root, i.MOUNT), export["ca"])

    def test_interrupted_setup_and_wrong_source(self):
        with loopback() as root:
            original = root.call
            def interrupt(path, *args, **kw):
                if path == p.SSH_ROLE:
                    raise RuntimeError("simulated interruption")
                return original(path, *args, **kw)
            args = root, i.public_key(), "192.0.2.10/32"
            with patch.object(root, "call", side_effect=interrupt), self.assertRaises(RuntimeError):
                p.provision(*args)
            ca = p.ca_key(root, i.MOUNT)
            self.assertEqual(p.provision(*args), {"ca": ca, "targets": []})
            self.assertFalse(i.ready())

    def test_mount_conflict(self):
        with loopback() as root:
            root.call("sys/mounts/" + i.MOUNT, {"type": "ssh", "description": "Unrelated operator"})
            with self.assertRaises(i.Error):
                p.provision(root, i.public_key(), "127.0.0.1/32")
            self.assertEqual(p.listed(root, i.MOUNT + "/issuers"), [])
            self.assertIsNone(root.call(p.ACL, missing=True))


if __name__ == "__main__":
    unittest.main()
