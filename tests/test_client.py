"""Offline protocol, trust and CLI tests. No external services or platform key stores."""
import base64
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization as fmt
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

spec = importlib.util.spec_from_file_location("baogate_client", Path(__file__).resolve().parents[1] / "client" / "baogate.py")
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)

SSHD = """authorizedkeysfile .ssh/authorized_keys
trustedusercakeys none
authorizedkeyscommand none
authorizedprincipalscommand none
authorizedprincipalsfile none
pubkeyauthentication yes
strictmodes yes
hostbasedauthentication no
authenticationmethods publickey
hostkey /etc/ssh/ssh_host_ed25519_key
hostkeyalgorithms ssh-ed25519
pubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh.com
"""


def ed():
    return ed25519.Ed25519PrivateKey.generate()


def key():
    return b.public(ed().public_key())


def row():
    return dict(id="a"*32, name="example", address="192.0.2.10", host_key=key(), port=22,
                principal="baogate-" + "a"*32, user="baogate", ca=key(), aliases=["short"])


def certificate(ca, public, principals, ttl=300, extra=False):
    now = int(time.time())
    obj = (fmt.SSHCertificateBuilder().public_key(fmt.load_ssh_public_key(public.encode()))
           .type(fmt.SSHCertificateType.USER).valid_principals([s.encode() for s in principals])
           .valid_after(now-15).valid_before(now+ttl).add_extension(b"permit-pty", b""))
    if extra:
        obj = obj.add_extension(b"permit-agent-forwarding", b"")
    return obj.sign(ca).public_bytes().decode()


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "device.json"
        self.setup_patch(b, "private_path", return_value=self.path)
        self.setup_patch(b, "windows", side_effect=AssertionError("Real key store forbidden"))
        self.setup_patch(b, "post", side_effect=AssertionError("Network forbidden"))
        self.setup_patch(b.subprocess, "run", side_effect=AssertionError("No real processes"))
        self.setup_patch(b.subprocess, "call", side_effect=AssertionError("No real SSH"))
        self.setup_patch(sys, "stdout", io.StringIO())
        self.setup_patch(sys, "stderr", io.StringIO())

    def setup_patch(self, target, attr, *args, **kwargs):
        p = patch.object(target, attr, *args, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def test_signing_and_resume(self):
        device = ed()
        pub = b.public(device.public_key())
        ident = dict(backend="file", key=pub, handle="unused")
        self.setup_patch(b, "identity", return_value=ident)
        self.setup_patch(b, "sign", side_effect=lambda c, data: b.b64(device.sign(data)))
        operations, challenges = [], []

        def broker(url, path, req):
            self.assertEqual(url, "https://test.invalid")
            self.assertEqual(req["key"], pub)
            if path == "challenge":
                challenges.append("challenge-" + str(len(challenges)))
                return {"nonce": challenges[-1]}
            self.assertEqual(path, "device")
            self.assertEqual(req["nonce"], challenges[-1])
            self.assertEqual(len(challenges), len(operations) + 1)
            canonical = json.dumps(req["body"], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            device.public_key().verify(base64.b64decode(req["signature"]),
                                       ("baogate-v1\n" + challenges[-1] + "\n" + canonical).encode("ascii"))
            op = req["body"]["op"]
            operations.append(op)
            if op == "list":
                return {"targets": [row()]}
            return dict(id="c"*32, name="sample", mode="client", fingerprint=b.fingerprint(pub),
                        status="pending" if len(operations) == 1 else "active")

        self.setup_patch(b, "post", side_effect=broker)
        self.assertEqual(b.main(["--server", "https://test.invalid/", "join", "--name", "sample", "--wait", "0"]), 2)
        with patch.dict(b.os.environ, {"BAOGATE_URL": "https://test.invalid"}):
            self.assertEqual(b.main(["list"]), 0)
            self.assertEqual(b.main(["join"]), 0)
            with self.assertRaises(b.Error):
                b.main(["join", "--name", "changed"])
        self.assertEqual(operations, ["join", "status", "list", "join"])
        self.assertEqual(b.identity.call_count, 1)
        if sys.platform != "win32":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertIn("example short", sys.stdout.getvalue())
        self.assertEqual(b.signing_input("n", {"z": "猫", "a": 1}), b'baogate-v1\nn\n{"a":1,"z":"\\u732b"}')

    def test_pending_install(self):
        device = key()
        config = dict(key=device, join=dict(mode="target", name="new", op="join"))
        status = dict(id="d"*32, name="new", mode="target", fingerprint=b.fingerprint(device))
        trust = dict(principal="baogate-" + status["id"], user="baogate", ca=key())
        b.save(self.path, config, initial=True)
        self.setup_patch(b, "request", side_effect=[dict(status, status="installing", trust=trust),
                                                   dict(status, status="active")])
        install = self.setup_patch(b, "target_account")
        self.assertEqual(b.resume(config, self.path, 0, submit=True), "active")
        install.assert_called_once_with(config, self.path, trust)
        self.assertEqual(b.request.call_args.args[1], {"op": "installed"})
        self.assertIn(b"restrict,pty,cert-authority", b.trust_line(config, trust))
        for bad in [dict(trust, user="root"), dict(trust, principal="baogate-" + "f"*32)]:
            with self.assertRaises(b.Error):
                b.trust_line(config, bad)
        with self.assertRaises(b.Error):
            b.trust_line(dict(config, ca_pin=b.fingerprint(key())), trust)
        with self.assertRaises(b.Error):
            b.validate_status(config, dict(status, status="active", id="a"*32))

    def test_live_role_overrides_requested_mode_without_rewriting_identity(self):
        conf = dict(id="a"*32, backend="file", key=key(), server="https://test.invalid",
                    join=dict(op="join", name="node", mode="target", host_key=key()))
        b.save(self.path, conf, initial=True)
        saved = self.path.read_bytes()
        base = dict(status="active", mode="target", id=conf["id"], name="node",
                    fingerprint=b.fingerprint(conf["key"]))
        auth = self.setup_patch(b, "request")
        listing = self.setup_patch(b, "targets", return_value=[row()])
        connect = self.setup_patch(b, "connect", return_value=0)
        with patch.dict(b.os.environ, {"BAOGATE_URL": conf["server"]}):
            for role in ("both", "client"):
                auth.return_value = dict(base, role=role)
                self.assertEqual(b.main(["status"]), 0)
                self.assertIn("Role " + role, sys.stdout.getvalue())
                for argv in (["list"], ["doctor", "example"], ["go", "example"]):
                    self.assertEqual(b.main(argv), 0)
            self.assertEqual(listing.call_count, 6)
            self.assertEqual(connect.call_count, 4)
            listing.reset_mock()
            connect.reset_mock()
            for reply in (base, dict(base, role="target"), dict(base, role="off"),
                          dict(base, role="client", status="revoked"), dict(base, role="unknown"),
                          dict(base, mode="client", role="client")):
                auth.return_value = reply
                for argv in (["list"], ["doctor", "example"], ["go", "example"]):
                    with self.assertRaises(b.Error):
                        b.main(argv)
            listing.assert_not_called()
            connect.assert_not_called()
            auth.return_value = dict(base, role="off")
            self.assertEqual(b.main(["status"]), 0)
            self.assertIn("Role off - paused", sys.stdout.getvalue())
            with self.assertRaises(b.Error):
                b.main(["join", "--attach", "node"])
        self.assertEqual(self.path.read_bytes(), saved)

    def test_attach_imported_target_with_current_user_device_key(self):
        host_key, device = key(), ed()
        pub = b.public(device.public_key())
        host_file = self.path.parent / "ssh_host_ed25519_key.pub"
        host_file.write_text(host_key + " synthetic-host\n", encoding="ascii")
        self.setup_patch(b, "HOST_FILE", host_file)
        self.setup_patch(b, "sys", types.SimpleNamespace(platform="linux"))
        self.setup_patch(b.platform, "system", return_value="Linux")
        new_key = self.setup_patch(b, "identity", return_value=dict(key=pub, backend="file", handle="test"))
        self.setup_patch(b, "sign", side_effect=lambda c, data: b.b64(device.sign(data)))
        install = self.setup_patch(b, "target_account")
        lstat = Path.lstat

        def permissions(path):
            if path == host_file:
                return types.SimpleNamespace(st_mode=0o100644, st_uid=0)
            return lstat(path)

        approved = False
        received = []

        def broker(server, path, message):
            self.assertEqual(message["key"], pub)
            self.assertNotEqual(message["key"], host_key)
            if path == "challenge":
                return {"nonce": "test-nonce-" + str(len(received))}
            body = message["body"]
            device.public_key().verify(base64.b64decode(message["signature"]),
                                       b.signing_input(message["nonce"], body))
            received.append(body)
            return dict(id="b"*32, name="imported", mode="client", fingerprint=b.fingerprint(pub),
                        status="active" if approved else "pending", role="both" if approved else "off")

        self.setup_patch(b, "post", side_effect=broker)
        with patch.dict(b.os.environ, {"BAOGATE_URL": "https://test.invalid"}), patch.object(Path, "lstat", permissions):
            self.assertEqual(b.main(["join", "--attach", "imported", "--wait", "0"]), 2)
            saved = self.path.read_bytes()
            self.assertIn(b.fingerprint(host_key), sys.stdout.getvalue())
            self.assertEqual(received[0], {"op": "join", "name": "imported", "mode": "client",
                                           "platform": "Linux", "attach_host_key": host_key})
            with self.assertRaises(b.Error):
                b.main(["list"])
            self.assertEqual(received[1], {"op": "status"})
            approved = True
            self.assertEqual(b.main(["join", "--wait", "0"]), 0)
            self.assertEqual(b.main(["join", "--attach", "imported", "--wait", "0"]), 0)
            self.assertEqual(received[2:], [received[0], received[0]])
            with self.assertRaises(b.Error):
                b.main(["join", "--attach", "another"])
            host_file.write_text(key(), encoding="ascii")
            with self.assertRaisesRegex(b.Error, "changed"):
                b.main(["join"])
            self.assertEqual(saved, self.path.read_bytes())
        new_key.assert_called_once()
        install.assert_not_called()
        b.subprocess.run.assert_not_called()

    def test_attach_rejects_incompatible_options_and_non_linux(self):
        self.setup_patch(b, "sys", types.SimpleNamespace(platform="win32"))
        self.setup_patch(b, "identity", side_effect=AssertionError("Unexpected key creation"))
        with patch.dict(b.os.environ, {"BAOGATE_URL": "https://test.invalid"}):
            for args in ([], ["--name", "another"], ["--mode", "both"], ["--mode", "target"],
                         ["--address", "192.0.2.5"], ["--port", "22"]):
                with self.assertRaises(b.Error):
                    b.main(["join", "--attach", "imported", *args])
        self.assertFalse(self.path.exists())

    def test_client_cannot_become_target(self):
        device = key()
        config = dict(key=device, join=dict(mode="client", name="example", op="join"))
        b.save(self.path, config, initial=True)
        reply = dict(id="d"*32, name="example", mode="client", fingerprint=b.fingerprint(device),
                     status="installing", trust={})
        self.setup_patch(b, "request", return_value=reply)
        install = self.setup_patch(b, "target_account")
        with self.assertRaises(b.Error):
            b.resume(config, self.path, 0, submit=True)
        install.assert_not_called()

    def test_read_only_operations_never_install(self):
        config = dict(id="d"*32, backend="file", key=key(), server="https://test.invalid",
                      join=dict(mode="both", name="new", op="join", host_key=key()))
        reply = dict(id=config["id"], name="new", mode="both", fingerprint=b.fingerprint(config["key"]),
                     status="installing", trust={})
        b.save(self.path, config, initial=True)
        self.setup_patch(b, "request", return_value=reply)
        install = self.setup_patch(b, "target_account")
        save = self.setup_patch(b, "save")
        with patch.dict(b.os.environ, {"BAOGATE_URL": config["server"]}):
            self.assertEqual(b.main(["status"]), 0)
            self.assertIn(b.fingerprint(config["join"]["host_key"]), sys.stdout.getvalue())
            for cmd in (["list"], ["doctor", "target"], ["go", "target"]):
                with self.assertRaises(b.Error):
                    b.main(cmd)
        self.assertEqual([c.args[1] for c in b.request.call_args_list], [{"op": "status"}]*4)
        install.assert_not_called()
        save.assert_not_called()
        config.pop("id")
        with self.assertRaises(b.Error):
            b.resume(config, self.path, 0)
        self.assertEqual(b.request.call_count, 4)

    def test_target_reject_existing_user_or_host_change(self):
        target = row()
        config = dict(id=target["id"], join=dict(mode="target", host_key=target["host_key"]))
        self.setup_patch(b, "local_host_key", return_value=target["host_key"])
        self.setup_patch(b, "safe_dir")
        pwd = types.SimpleNamespace(getpwnam=lambda u: object())
        with patch.dict(sys.modules, {"pwd": pwd}):
            with self.assertRaisesRegex(b.Error, "existing account"):
                b.target_account(config, self.path, target)
            b.local_host_key.return_value = key()
            with self.assertRaisesRegex(b.Error, "key changed"):
                b.target_account(config, self.path, target)
        b.subprocess.run.assert_not_called()

    def test_directory(self):
        one = row()
        legacy = dict(row(), name="older", id="b"*32, user="guest", address="192.0.2.20", aliases=[],
                      principal="prior-older-guest-" + "9"*32)
        self.setup_patch(b, "request", return_value={"targets": [one, legacy]})
        self.assertEqual(b.targets({}), [one, legacy])
        mixed = {"ca_pins": [b.fingerprint(one["ca"]), b.fingerprint(legacy["ca"])]}
        self.assertTrue(all(b.trusted_ca(r["ca"], mixed) for r in (one, legacy)))
        pinned = {"ca_pin": b.fingerprint(one["ca"])}
        self.assertEqual(b.targets(pinned), [one, legacy])
        b.request.reset_mock()
        with self.assertRaisesRegex(b.Error, "CA fingerprint"):
            b.connect(pinned, legacy, False, [])
        b.request.assert_not_called()
        for field, value in [("address", "-oProxyCommand=bad"), ("user", "root"), ("aliases", ["SHORT"]),
                             ("host_key", one["host_key"]), ("port", True), ("principal", "*")]:
            b.request.return_value = {"targets": [one, dict(legacy, **{field: value})]}
            with self.assertRaises((b.Error, ValueError)):
                b.targets({})

    def test_sshd_policies(self):
        b.sshd_policy(SSHD)
        for old, new in [(".ssh/authorized_keys", ".ssh/authorized_keys .ssh/authorized_keys2"),
                         ("trustedusercakeys none", "trustedusercakeys /etc/ca.pub"),
                         ("authorizedkeyscommand none", "authorizedkeyscommand /bin/key"),
                         ("authorizedprincipalsfile none", "authorizedprincipalsfile /etc/admin"),
                         ("authenticationmethods publickey", "authenticationmethods any"),
                         ("hostbasedauthentication no", "hostbasedauthentication yes"),
                         ("ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"),
                         ("strictmodes yes", "strictmodes no")]:
            with self.subTest(setting=old), self.assertRaises(b.Error):
                b.sshd_policy(SSHD.replace(old, new))

    def test_target_install_resume_remove(self):
        host = row()
        trust = {k: host[k] for k in ("user", "principal", "ca")}
        conf = dict(id=host["id"], join=dict(mode="target", host_key=host["host_key"],
                                           address=host["address"], port=host["port"]))
        b.save(self.path, conf, initial=True)
        home = self.path.parent / "mock-root" / "target"
        auth = home / ".ssh" / "authorized_keys"
        self.setup_patch(b, "HOME", home)
        self.setup_patch(b, "sys", types.SimpleNamespace(platform="linux"))
        self.setup_patch(b, "local_host_key", return_value=host["host_key"])
        self.setup_patch(b.shutil, "which", return_value="/usr/bin/sudo")
        accounts = []
        failure = None

        def lookup(user):
            if not accounts:
                raise KeyError(user)
            return accounts[0]

        def simulate(argv, **kwargs):
            ok = types.SimpleNamespace(returncode=0, stdout="", stderr="")
            self.assertEqual(kwargs["env"]["LC_ALL"], "C")
            if argv[0] == "/usr/sbin/sshd":
                self.assertIn(argv[1], ("-t", "-T"))
                ok.stdout = SSHD
                if failure == "sshd" and accounts:
                    ok.returncode = 1
                return ok
            self.assertEqual(argv[-1], "baogate")
            if argv[0] == "/usr/sbin/useradd":
                self.assertFalse(accounts)
                self.assertEqual(argv[argv.index("--expiredate") + 1], "1")
                accounts.append(types.SimpleNamespace(pw_uid=1001, pw_dir=str(home), pw_shell="/bin/sh"))
            elif argv[0] == "/usr/sbin/usermod":
                self.assertTrue(auth.exists())
                self.assertEqual(argv[argv.index("--expiredate") + 1], "")
                if failure == "unlock":
                    ok.returncode = 1
            elif argv[0] == "/usr/bin/id":
                ok.stdout = "baogate wheel" if failure == "group" else "baogate"
            elif argv[0] == "/usr/bin/passwd":
                ok.stdout = "baogate P" if failure == "unlocked" else "baogate L"
            elif argv[0] == "/usr/sbin/userdel":
                self.assertFalse(auth.exists())
                accounts.clear()
            else:
                self.assertEqual(argv, ["/usr/bin/sudo", "-n", "-l", "-U", "baogate"])
                ok.returncode = 1
                ok.stdout = "User baogate is not allowed to run sudo on test."
                if failure == "sudoerror":
                    ok.stderr = "sudo: configuration failure"
                if failure == "allowed":
                    ok.returncode = 0
                    ok.stdout = "User baogate may run the following commands"
            return ok

        lstat = Path.lstat

        def fake_permissions(path):
            st = lstat(path)
            if path == auth:
                return types.SimpleNamespace(st_uid=0, st_mode=0o100644, st_nlink=1)
            if path in (home.parent.parent, home.parent, home, auth.parent):
                return types.SimpleNamespace(st_uid=0, st_mode=0o40755)
            return st

        b.subprocess.run.side_effect = simulate
        with patch.dict(sys.modules, {"pwd": types.SimpleNamespace(getpwnam=lookup)}), \
                patch.object(Path, "lstat", fake_permissions):
            for failure in ("sshd", "group", "unlocked", "sudoerror", "allowed", "unlock"):
                with self.subTest(failure=failure), self.assertRaises(b.Error):
                    b.target_account(conf, self.path, trust)
                self.assertFalse(accounts)
                self.assertFalse(home.parent.exists())
                self.assertNotIn("installed", conf)
            failure = None
            b.target_account(conf, self.path, trust)
            original = auth.read_bytes()
            self.assertEqual(original, b.trust_line(conf, trust))
            b.target_account(conf, self.path, trust)
            auth.write_bytes(b"existing unmanaged trust\n")
            with self.assertRaisesRegex(b.Error, "Unexpected SSH trust"):
                b.target_account(conf, self.path, trust)
            self.assertEqual(auth.read_bytes(), b"existing unmanaged trust\n")
            auth.write_bytes(original)
            with patch.object(b.os, "geteuid", return_value=0, create=True), \
                    patch.object(b, "save") as saved:
                b.target_account(conf, self.path, trust, remove=True)
                saved.assert_called_once()
            self.assertFalse(accounts)
            self.assertFalse(home.exists())
            self.assertTrue(conf["removed"])

    def test_bad_certificates(self):
        ca = ed()
        host = dict(row(), ca=b.public(ca.public_key()))
        temp, principals = key(), [host["principal"]]
        b.verify_cert(host, temp, certificate(ca, temp, principals))
        for cert in (certificate(ed(), temp, principals), certificate(ca, key(), principals),
                     certificate(ca, temp, principals + ["other"]), certificate(ca, temp, principals, 900),
                     certificate(ca, temp, principals, extra=True)):
            with self.assertRaises(b.Error):
                b.verify_cert(host, temp, cert)

    def test_ssh_isolation(self):
        ca = ed()
        host = dict(row(), ca=b.public(ca.public_key()))
        pubs = set()

        def sign(_, request):
            self.assertEqual(request["target"], host["id"])
            pub = request["public_key"]
            self.assertNotIn(pub, pubs)
            pubs.add(pub)
            return {"certificate": certificate(ca, pub, [host["principal"]])}

        def ssh(command):
            self.assertEqual(command[:3], [b.ssh_executable(), "-F", "none"])
            self.assertTrue(Path(command[0]).is_absolute())
            for option in ("StrictHostKeyChecking=yes", "ControlPath=none", "IdentityAgent=none",
                           "HostKeyAlgorithms=ssh-ed25519", "IdentitiesOnly=yes"):
                self.assertIn(option, command)
            folder = Path(command[command.index("-i") + 1]).parent
            self.assertEqual((folder / "hosts").read_text().strip(), "baogate-peer " + host["host_key"])
            self.assertEqual(command[-1], "echo 'x;y'")
            return 0

        self.setup_patch(b, "request", side_effect=sign)
        self.setup_patch(b.subprocess, "call", side_effect=ssh)
        for _ in range(2):
            self.assertEqual(b.connect({}, host, False, ["echo", "x;y"]), 0)
            self.assertFalse(list(self.path.parent.iterdir()))

    def test_mocked_windows_backends(self):
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = private.public_key().public_numbers()
        fake = types.SimpleNamespace(name="nt")
        with patch.object(b, "os", fake):
            b.windows.side_effect = [b.b64(nums.e.to_bytes(3, "big")) + ":" + b.b64(nums.n.to_bytes(256, "big")),
                                     b.b64(private.sign(b"test", padding.PKCS1v15(), hashes.SHA256()))]
            config = b.identity(True)
            self.assertEqual(config["backend"], "tpm")
            self.assertEqual(config["key"], b.public(private.public_key()))
            private.public_key().verify(base64.b64decode(b.sign(config, b"test")), b"test",
                                        padding.PKCS1v15(), hashes.SHA256())
            b.windows.side_effect = b.Error("TPM unavailable")
            with self.assertRaises(b.Error):
                b.identity(True)
            with self.assertRaises(b.Error):
                b.sign(config, b"new")
            buf = []

            def dpapi(op, name="", data=b""):
                if op == "create":
                    raise b.Error("no TPM")
                if op == "protect":
                    buf.append(data)
                    return b.b64(b"ciphertext")
                self.assertEqual(op, "unprotect")
                self.assertEqual(data, b"ciphertext")
                return b.b64(buf.pop())

            b.windows.side_effect = dpapi
            fallback = b.identity()
            self.assertEqual(fallback["backend"], "dpapi")
            fmt.load_ssh_public_key(fallback["key"].encode()).verify(base64.b64decode(b.sign(fallback, b"m")), b"m")

    def test_bad_urls(self):
        for url in ("http://example.invalid", "https://a@b", "https://host/#", "https://a?b", "https://a\nb"):
            with self.assertRaises(b.Error):
                b.server_url(url)


if __name__ == "__main__":
    unittest.main()
