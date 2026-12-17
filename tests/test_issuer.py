"""Offline tests of the signed broker identity and owner-side guardrails."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, padding

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    import issuer as i
    import provision as p
finally:
    sys.path.pop(0)


def ed_key():
    key = ed25519.Ed25519PrivateKey.generate().public_key()
    return key.public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()


class Offline(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "issuer.pem"
        env = patch.dict(os.environ, BAOGATE_DATA=work.name, BAOGATE_LEGACY_MOUNT="")
        env.start()
        self.addCleanup(env.stop)

    def test_race_persistent_key_and_jwt(self):
        with ThreadPoolExecutor(2) as pool:
            one, two = pool.map(lambda n: i.public_key(), range(2))
        self.assertEqual(one, two)
        self.assertEqual(p.normalized_public(one), one)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        key = ser.load_pem_public_key(one.encode())
        self.assertEqual(key.key_size, 3072)
        header, body, signature = i._jwt().split(".")
        decode = lambda x: base64.urlsafe_b64decode(x + "===")
        key.verify(decode(signature), (header + "." + body).encode(), padding.PKCS1v15(), hashes.SHA256())
        self.assertEqual(json.loads(decode(header))["alg"], "RS256")
        claims = json.loads(decode(body))
        self.assertEqual((claims["iss"], claims["aud"], claims["sub"]),
                         (i.ISSUER, i.AUDIENCE, i.SUBJECT))
        self.assertEqual(claims["exp"] - claims["iat"], 45)

    def test_corrupt_key_not_replaced(self):
        self.path.write_bytes(b"broken")
        with self.assertRaises(i.Error):
            i.public_key()
        self.assertEqual(self.path.read_bytes(), b"broken")

    @unittest.skipUnless(os.name == "posix", "POSIX filesystem permissions")
    def test_insecure_key_not_accepted(self):
        i.public_key()
        self.path.chmod(0o644)
        with self.assertRaises(i.Error):
            i.public_key()
        self.path.unlink()
        self.path.symlink_to(self.path.parent / "other")
        with self.assertRaises(i.Error):
            i.public_key()

    def test_endpoint_validation(self):
        self.assertTrue(i.Client("http://openbao:8200").internal)
        self.assertFalse(i.Client("https://example.invalid:8200/").internal)
        for uri in ("http://example.invalid", "http://openbao:8200/other", "https://a@b",
                    "https://a?x", "https://a\\b", "", "https://a#fragment"):
            with self.assertRaises(i.Error):
                i.Client(uri)

    def test_bad_signing_input_never_gets_a_token(self):
        key = ed_key()
        with patch.object(i, "_session") as session:
            for value in ("", "root", "baogate-" + "a"*31, "baogate-" + "a"*32 + ",root"):
                with self.assertRaises(i.Error):
                    i.sign(value, key, False)
            with self.assertRaises(i.Error):
                i.sign("legacy", key, True)
            with self.assertRaises(i.Error):
                i.sign("baogate-" + "b"*32, key + "\n" + key, False)
            with patch.dict(os.environ, BAOGATE_LEGACY_MOUNT="old"):
                with self.assertRaises(i.Error):
                    i.sign("bad/path", key, True)
            session.assert_not_called()

    def test_source_and_registry(self):
        p.source_address("192.0.2.3/32")
        for source in ("192.0.2.3", "192.0.2.0/24", "0.0.0.0/32", "::1/128"):
            with self.assertRaises((ValueError, i.Error)):
                p.source_address(source)
        p.legacy_options("inventory/data/servers", "old", "operator")
        for registry, mount, user in (("inventory/data/../bad", "old", "operator"),
                                      ("inventory/data/servers", i.MOUNT, "operator"),
                                      ("inventory/data/servers", "old", "root"), (None, "old", None)):
            with self.assertRaises(i.Error):
                p.legacy_options(registry, mount, user)

    def test_reject_wide_roles(self):
        for field, value in (("allow_host_certificates", True), ("allow_empty_principals", True),
                             ("allowed_users", "*"), ("max_ttl", 301), ("default_user", "other")):
            actual = dict(p.SSH_TEMPLATE, issuer_ref="default", allowed_users="old", default_user="old")
            actual[field] = value
            with self.assertRaises(i.Error):
                p.verify_signer(actual, "old")

    def test_private_terminal_required(self):
        with patch.dict(os.environ, CI="true"), patch.object(p.getpass, "getpass") as prompt:
            with self.assertRaises(i.Error):
                p.owner_login(None, "owner")
            prompt.assert_not_called()

    def test_failed_install_revokes_owner_without_export(self):
        pem = self.path.parent / "broker.pub"
        pem.write_text(i.public_key(), encoding="ascii")
        args = SimpleNamespace(url="https://example.invalid", user="owner", public_key=pem,
                               source="192.0.2.10/32", registry=None, legacy_mount=None,
                               legacy_user=None, apply=True, out=self.path.parent / "seed.json")
        with patch.object(p, "owner_login") as login, patch.object(i.Client, "revoke") as revoke, \
                patch.object(p, "provision", side_effect=i.Error("Interrupted")):
            with self.assertRaises(i.Error):
                p.run(args)
            login.assert_called_once()
            revoke.assert_called_once()
            self.assertFalse(args.out.exists())
            args.out.write_text("untouched", encoding="ascii")
            with self.assertRaises(i.Error):
                p.run(args)
            login.assert_called_once()
            self.assertEqual(args.out.read_text(encoding="ascii"), "untouched")

    def test_error_hides_private_path(self):
        error = i.HTTPError(403, "auth/userpass/login/hidden")
        self.assertIn("owner login", str(error))
        self.assertNotIn("hidden", str(error))


if __name__ == "__main__":
    unittest.main()
