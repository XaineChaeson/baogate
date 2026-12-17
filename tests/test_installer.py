"""Check the standalone installer ACL against the disposable loopback server."""
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import sys
import unittest

from cryptography.hazmat.primitives import serialization as ser

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from test_issuer_openbao import i, loopback, p, public
finally:
    sys.path.pop(0)

POLICY = "baogate-install"
USER = "baogate-installer"
ACL = Path(__file__).resolve().parents[1] / "deploy" / "installer.hcl"


@unittest.skipUnless(os.environ.get("BAOGATE_TEST_BAO"), "Local OpenBao binary not selected")
class Installer(unittest.TestCase):
    @contextmanager
    def login(self, password):
        client = i.Client(os.environ["BAO_ADDR"])
        auth = client.call("auth/userpass/login/" + USER, {"password": password})["auth"]
        client.token = auth["client_token"]
        try:
            self.assertEqual(auth["policies"], [POLICY])
            self.assertFalse(auth.get("identity_policies"))
            self.assertTrue(0 < auth["lease_duration"] <= 300)
            yield client
        finally:
            client.revoke()
        self.assertIsNone(client.token)

    def test_standalone(self):
        with loopback() as root:
            root.call("sys/auth/userpass", {"type": "userpass"})
            root.call("sys/policies/acl/" + POLICY, {"policy": ACL.read_text(encoding="utf-8")})
            password = secrets.token_urlsafe(32)
            root.call("auth/userpass/users/" + USER, dict(
                password=password, token_policies=[POLICY], token_no_default_policy=True,
                token_ttl="5m", token_max_ttl="5m"))

            args = i.public_key(), "127.0.0.1/32"
            with self.login(password) as owner:
                export = p.provision(owner, *args)
                self.assertEqual(export["targets"], [])
                self.assertEqual(export["ca"], p.ca_key(root, i.MOUNT))

            principal = "baogate-" + "b" * 32
            key = public()
            with self.login(password) as owner:
                self.assertEqual(p.provision(owner, *args), export)
                forbidden = [
                    ("sys/mounts/unrelated", {"type": "ssh"}),
                    ("sys/auth/unrelated", {"type": "jwt"}),
                    ("sys/policies/acl/unrelated", {"policy": ACL.read_text(encoding="utf-8")}),
                    ("auth/token/create", {}), ("secret/data/unrelated", None),
                    (i.MOUNT + "/sign/device", dict(public_key=key, valid_principals=principal,
                                                   ttl="5m", cert_type="user")),
                ]
                for path, payload in forbidden:
                    with self.subTest(path=path):
                        with self.assertRaises(i.HTTPError) as failure:
                            owner.call(path, payload)
                        self.assertEqual(failure.exception.code, 403)

            root.call("auth/userpass/users/" + USER, method="DELETE")
            root.call("sys/policies/acl/" + POLICY, method="DELETE")
            self.assertTrue(i.ready())
            cert = ser.load_ssh_public_identity(i.sign(principal, key, False).encode())
            self.assertEqual(cert.valid_principals, [principal.encode()])
            self.assertEqual(cert.signature_key().public_bytes(
                ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode(), export["ca"])
            self.assertEqual(cert.public_key().public_bytes(
                ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode(), key)


if __name__ == "__main__":
    unittest.main()
