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
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes, serialization as fmt
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

spec = importlib.util.spec_from_file_location("baogate_client", Path(__file__).resolve().parents[1] / "client" / "baogate.py")
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)
post_once = b.post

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


def windows_row():
    return dict(row(), platform="Windows", user="build.user-1_test",
                windows_sid="S-1-5-21-123456-234567-345678-500", accounts=[])


def windows_registration():
    target = windows_row()
    config = dict(id=target["id"], key=key(), backend="tpm", handle="synthetic-device-handle",
                  ca_pins=[b.fingerprint(target["ca"])],
                  join=dict(platform="Windows", mode="client", name=target["name"]))
    host = dict(user=target["user"], windows_sid=target["windows_sid"], host_key=target["host_key"],
                port=22222, address="192.168.10.8")
    trust = {k: target[k] for k in ("user", "principal", "ca")}
    return config, host, trust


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
        for field, value in [("address", "-oProxyCommand=bad"), ("user", "-root"), ("aliases", ["SHORT"]),
                             ("host_key", one["host_key"]), ("port", True), ("principal", "*")]:
            b.request.return_value = {"targets": [one, dict(legacy, **{field: value})]}
            with self.assertRaises((b.Error, ValueError)):
                b.targets({})

    def test_account_selection_and_doctor(self):
        ca = ed()
        extra = dict(id="b"*32, user="BuildUser", principal="baogate-" + "b"*32, ca=b.public(ca.public_key()))
        host = dict(row(), user="root", ca=extra["ca"], accounts=[extra])
        calls = []

        def broker(_, req):
            if req["op"] == "list":
                return {"targets": [host]}
            calls.append(req)
            self.assertEqual(req["target"], host["id"])
            selected = extra if req.get("account") == extra["id"] else host
            return {"certificate": certificate(ca, req["public_key"], [selected["principal"]])}

        self.setup_patch(b, "request", side_effect=broker)
        rows = b.targets({})
        self.assertIs(b.select_account(rows, "example"), host)
        self.assertIs(b.select_account(rows, "root@SHORT"), host)
        selected = b.select_account(rows, "BuildUser@short")
        self.assertEqual(selected["id"], host["id"])
        self.assertEqual(selected["account"], extra["id"])
        with self.assertRaises(b.Error):
            b.select_account(rows, "builduser@example")
        for account, uid, success in ((host, 0, True), (selected, 501, True), (host, 1000, False), (selected, 0, False)):
            result = types.SimpleNamespace(returncode=0, stdout=f"{account['user']}\n{uid}\n")
            with patch.object(b.subprocess, "run", return_value=result) as run:
                if success:
                    self.assertEqual(b.connect({}, account, True, []), 0)
                else:
                    with self.assertRaises(b.Error):
                        b.connect({}, account, True, [])
                cmd = run.call_args.args[0]
                self.assertEqual(cmd[cmd.index("-l")+1], account["user"])
                self.assertEqual(cmd[-1], "id -un && id -u")
        self.assertNotIn("account", calls[0])
        self.assertEqual(calls[1]["account"], extra["id"])
        host.update(user=None, principal=None, ca=None)
        rows = b.targets({})
        with self.assertRaisesRegex(b.Error, "user@target"):
            b.select_account(rows, "example")
        self.assertEqual(b.select_account(rows, "BuildUser@example")["account"], extra["id"])
        extra["principal"] = "baogate-" + host["id"]
        with self.assertRaises(b.Error):
            b.targets({})

    def test_windows_target_binding(self):
        host = windows_row()
        broker = self.setup_patch(b, "request", return_value={"targets": [host]})
        rows = b.targets({})
        self.assertIs(b.select_account(rows, "example"), host)
        self.assertIs(b.select_account(rows, host["user"] + "@SHORT"), host)
        for selector in ("Build.user-1_test@example", r"domain\build.user-1_test@example", "guest@example"):
            with self.assertRaises(b.Error):
                b.select_account(rows, selector)
        extra = dict(id="b"*32, user="guest", principal="baogate-" + "b"*32, ca=host["ca"])
        invalid = [dict(platform="windows"), dict(platform="Linux"), dict(account="b"*32),
                   dict(accounts=[extra]), dict(accounts=None), dict(principal="other-host")]
        invalid += [dict(user=u) for u in (None, "user.", "a"*21, "Build", r"host#\user", "a@b", "u&v",
                                          "-bad", ".user", "u$er", "u ser", "u\n", "\u0131")]
        invalid += [dict(windows_sid=s) for s in (None, "", "S-1-5-18", "S-1-5-21-1-2-3",
                    "S-1-5-21-1-2-3-0", "S-1-5-21-1-2-3-0500", "S-1-5-21-1-2-3-4294967296",
                    "S-1-5-21-1-2-3-500\n", "S-1-5-21-4294967296-2-3-500")]
        for changes in invalid:
            with self.subTest(changes=changes):
                broker.return_value = {"targets": [dict(host, **changes)]}
                with self.assertRaises(b.Error):
                    b.targets({})
        for absent in ("platform", "windows_sid"):
            broker.return_value = {"targets": [{k: v for k, v in host.items() if k != absent}]}
            with self.assertRaises(b.Error):
                b.targets({})
        broker.return_value = {"targets": [dict(row(), accounts=[dict(extra, windows_sid=host["windows_sid"])])]}
        with self.assertRaises(b.Error):
            b.targets({})
        broker.return_value = {"targets": [dict(row(), user=host["user"])]}
        with self.assertRaises(b.Error):
            b.targets({})

    def test_single_domain_sam_binding_only_on_windows(self):
        config, host, trust = windows_registration()
        broker = self.setup_patch(b, "request")
        sources = ["10.1.1.4"]
        for user in ("build.user", r"lab-1\build.user", "a"*15 + "\\" + "b"*20):
            target = dict(windows_row(), user=user)
            broker.return_value = {"targets": [target]}
            rows = b.targets({})
            self.assertIs(b.select_account(rows, user + "@example"), target)
            self.assertIs(b.select_account(rows, "short"), target)
            plan = b.windows_install_plan(config, dict(host, user=user), dict(trust, user=user), sources)
            self.assertEqual(plan["user"], user)
            if "\\" in user:
                for other in (user.upper(), user.split("\\")[-1], "other\\" + user.split("\\")[-1]):
                    with self.assertRaises(b.Error):
                        b.select_account(rows, other + "@example")
                    with self.assertRaises(b.Error):
                        b.windows_install_plan(config, dict(host, user=user), dict(trust, user=other), sources)
        for user in (r"\sam", "domain\\", r"domain\\sam", r"dom\sub\sam", r"DOM\sam", r"dom\Sam",
                     r"domain.example\sam", r"*\sam", r"dom\*", r"do?m\sam", r"dom\sa?", r"dom\sa[m]",
                     r".\sam", r"-dom\sam", r"dom-\sam", r"_dom\sam", "a"*16 + r"\sam", "dom/sam", r"azuread\sam",
                     r"dom\sam@realm", r"dom\sa m", r"dom\sam.", "dom\\sam\n"):
            broker.return_value = {"targets": [dict(windows_row(), user=user)]}
            with self.subTest(user=user), self.assertRaises(b.Error):
                b.targets({})
            with self.subTest(plan_user=user), self.assertRaises(b.Error):
                b.windows_install_plan(config, dict(host, user=user), dict(trust, user=user), sources)
        for linux in (row(), dict(row(), platform="Linux")):
            broker.return_value = {"targets": [dict(linux, user=r"dom\sam")]}
            with self.assertRaises(b.Error):
                b.targets({})
            with self.assertRaises(b.Error):
                b.select_account([linux], r"dom\sam@example")

    def test_windows_install_plan_public_fields_and_scope(self):
        config, host, trust = windows_registration()
        sources = ["192.168.10.11", "10.14.1.0/24", "172.31.4.9/32", "192.168.10.11/32"]
        plan = b.windows_install_plan(config, host, dict(trust, ignored="server-extra"), sources)
        self.assertEqual(plan, dict(user=host["user"], sid=host["windows_sid"], port=22222,
                                   address=host["address"], host_key=host["host_key"], ca=trust["ca"],
                                   principal=trust["principal"],
                                   sources=["10.14.1.0/24", "172.31.4.9/32", "192.168.10.11/32"]))
        for private in (config["handle"], config["key"], "server-extra"):
            self.assertNotIn(private, json.dumps(plan))
        for bad in ([], [0x0a010101], ("10.1.1.1",), [f"10.1.1.{i}" for i in range(1, 18)],
                    ["0.0.0.0/0"], ["::/0"], ["fc00::/7"],
                    ["192.168.0.0/15"], ["172.15.0.1"], ["172.32.0.1"], ["192.168.1.15/24"],
                    ["127.0.0.1"], ["169.254.0.1"], ["10.0.0.1", "192.0.2.4"], ["10.1.1.1;echo"]):
            with self.subTest(sources=bad), self.assertRaises((b.Error, ValueError)):
                b.windows_install_plan(config, host, trust, bad)
        for address in ("0.0.0.0", "127.0.0.1", "::1", "192.0.2.4", "10.1.1.0/24", "10.1.1.1;exit"):
            with self.subTest(address=address), self.assertRaises((b.Error, ValueError)):
                b.windows_install_plan(config, dict(host, address=address), trust, sources)
        for port in (22, 1023, 65536, True, 22222.0):
            with self.subTest(port=port), self.assertRaises(b.Error):
                b.windows_install_plan(config, dict(host, port=port), trust, sources)
        for port in (1024, 65535):
            self.assertEqual(b.windows_install_plan(config, dict(host, port=port), trust, sources)["port"], port)

    def test_windows_install_plan_rejects_substituted_trust(self):
        config, host, trust = windows_registration()
        sources = ["10.14.1.4"]
        for change in (dict(user="other"), dict(principal="baogate-" + "b"*32),
                       dict(principal=trust["principal"] + ",root"), dict(ca=key())):
            with self.subTest(change=change), self.assertRaises(b.Error):
                b.windows_install_plan(config, host, dict(trust, **change), sources)
        for ca in (config["key"], host["host_key"]):
            with self.assertRaises(b.Error):
                b.windows_install_plan(dict(config, ca_pins=[]), host, dict(trust, ca=ca), sources)
        for ident in ("abc", "A"*32, "a"*32 + ",other"):
            with self.assertRaises(b.Error):
                b.windows_install_plan(dict(config, id=ident), host,
                                       dict(trust, principal="baogate-" + ident), sources)
        for change in (dict(windows_sid="S-1-5-18"), dict(windows_sid="S-1-5-21-1-2-3-4294967296"),
                       dict(user="Build"), dict(user=r"domain\user\extra"), dict(user="user."),
                       dict(host_key=config["key"]),
                       dict(host_key=host["host_key"] + " comment"), dict(accounts=[{"user": "other"}])):
            with self.subTest(change=change), self.assertRaises((b.Error, ValueError)):
                altered = dict(host, **change)
                b.windows_install_plan(config, altered, dict(trust, user=altered["user"]), sources)

    def windows_host_fixture(self):
        # Simulate the original approved Windows user. No native directory,
        # account, key store, UAC, gateway, listener or executable is queried.
        config, host, trust = windows_registration()
        args = types.SimpleNamespace(wait=0, port=host["port"], address=host["address"],
                                     allow_from=["10.14.1.4"])
        status = dict(id=config["id"], fingerprint=b.fingerprint(config["key"]), status="active",
                      role="client", mode="client", name=config["join"]["name"])
        info = dict(user=host["user"], windows_sid=host["windows_sid"], service=False)
        root = self.path.parent
        staged = root / "windows_host_ed25519"
        staged.write_bytes(b"synthetic")
        staged.with_suffix(".pub").write_text(host["host_key"] + " test\n", encoding="ascii")
        ssh = root / "OpenSSH"
        ssh.mkdir()
        for name in ("sshd.exe", "ssh-keygen.exe", "ssh-keyscan.exe"):
            (ssh / name).touch()
        self.setup_patch(b, "os", types.SimpleNamespace(name="nt", path=b.os.path))
        self.setup_patch(b, "system_directory", return_value=root)
        self.setup_patch(b, "private_check", side_effect=lambda p: self.assertEqual(p.parent, root))
        self.setup_patch(b, "windows_info", return_value=info)
        self.setup_patch(b, "save", side_effect=lambda path, data, initial: path.write_text(
            json.dumps(data), encoding="utf-8"))
        self.setup_patch(b, "start_windows_service")
        self.setup_patch(b, "request")
        return args, config, host, trust, status, info, staged

    def test_windows_host_requires_approval(self):
        args, config, host, trust, status, info, staged = self.windows_host_fixture()
        for changed in (dict(role="off"), dict(status="revoked"), dict(status="pending"),
                        dict(fingerprint=b.fingerprint(key())), dict(id="b"*32)):
            b.request.return_value = dict(status, **changed)
            with self.assertRaises(b.Error):
                b.windows_host(args, config, self.path)
        b.windows_info.assert_not_called()
        b.request.reset_mock()
        b.request.side_effect = [status, {"status": "pending"}]
        self.assertEqual(b.windows_host(args, config, self.path), 2)
        self.assertEqual([c.args[1] for c in b.request.call_args_list],
                         [{"op": "status"}, dict(host, op="host_request")])
        b.request.reset_mock()
        args.wait = 30
        b.request.side_effect = [status, {"status": "pending"}, {"status": "rejected"}]
        with patch.object(b.time, "sleep"), self.assertRaises(b.Error):
            b.windows_host(args, config, self.path)
        self.assertEqual([c.args[1]["op"] for c in b.request.call_args_list],
                         ["status", "host_request", "host_status"])
        args.wait = 0
        info["service"] = True
        b.request.side_effect = [status, dict(status="installing", trust=trust)]
        with self.assertRaises(b.Error):
            b.windows_host(args, config, self.path)
        self.assertTrue(staged.exists())
        b.save.assert_not_called()
        b.start_windows_service.assert_not_called()
        b.subprocess.run.assert_not_called()

    def test_windows_host_cannot_replace_identity_or_activate_on_failure(self):
        args, config, host, trust, status, info, staged = self.windows_host_fixture()
        for changes in (dict(platform="Linux"), dict(mode="target"), dict(mode="both")):
            with self.assertRaises(b.Error):
                b.windows_host(args, dict(config, join=dict(config["join"], **changes)), self.path)
        b.request.assert_not_called()
        approval = dict(status="installing", trust=trust)
        b.request.side_effect = [status, dict(approval, trust=dict(trust, user="other"))]
        with self.assertRaises(b.Error):
            b.windows_host(args, config, self.path)
        b.save.assert_not_called()
        b.start_windows_service.assert_not_called()
        b.request.reset_mock()
        b.request.side_effect = [status, approval]
        b.start_windows_service.side_effect = b.Error("simulated installation failure")
        with self.assertRaisesRegex(b.Error, "simulated installation failure"):
            b.windows_host(args, config, self.path)
        self.assertTrue(staged.exists())
        self.assertEqual([c.args[1]["op"] for c in b.request.call_args_list], ["status", "host_request"])
        b.subprocess.run.assert_not_called()

    def test_windows_host_verifies_listener_before_activation_and_reuses_plan(self):
        args, config, host, trust, status, info, staged = self.windows_host_fixture()
        approval = dict(status="installing", trust=trust)
        plan = b.windows_install_plan(config, host, trust, args.allow_from)
        b.request.side_effect = [status, approval]
        wrong = f"[{args.address}]:{args.port} {key()}\n".encode("ascii")
        b.subprocess.run.side_effect = [types.SimpleNamespace(returncode=0, stdout=wrong)]
        with self.assertRaisesRegex(b.Error, "host key"):
            b.windows_host(args, config, self.path)
        b.start_windows_service.assert_called_once_with(plan)
        self.assertEqual([c.args[1]["op"] for c in b.request.call_args_list], ["status", "host_request"])
        self.assertTrue(staged.is_file())
        info["service"] = True
        args.allow_from = ["10.14.1.0/24"]
        b.request.side_effect = [status, approval]
        with self.assertRaisesRegex(b.Error, "parameters changed"):
            b.windows_host(args, config, self.path)
        args.allow_from = ["10.14.1.4"]
        b.request.side_effect = [status, approval, {"status": "active"}]
        good = f"[{args.address}]:{args.port} {host['host_key']}\n".encode("ascii")
        b.subprocess.run.side_effect = [types.SimpleNamespace(returncode=0, stdout=good)]
        self.assertEqual(b.windows_host(args, config, self.path), 0)
        self.assertEqual(b.request.call_args.args[1], dict(host, op="host_installed"))
        self.assertFalse(staged.exists())
        self.assertTrue(staged.with_suffix(".pub").is_file())
        b.start_windows_service.assert_called_once_with(plan)
        b.save.assert_called_once()

    def test_windows_doctor_and_go(self):
        ca = ed()
        host = dict(windows_row(), ca=b.public(ca.public_key()))
        pinned = {"ca_pins": [b.fingerprint(host["ca"])]}

        def sign(config, req):
            self.assertEqual(set(req), {"op", "target", "public_key"})
            self.assertEqual(req["target"], host["id"])
            return {"certificate": certificate(ca, req["public_key"], [host["principal"]])}

        broker = self.setup_patch(b, "request", side_effect=sign)
        with self.assertRaisesRegex(b.Error, "CA fingerprint"):
            b.connect({"ca_pin": b.fingerprint(key())}, host, True, [])
        with self.assertRaises(b.Error):
            b.connect(pinned, dict(host, windows_sid=None), True, [])
        for command in ([""], ["app", "a\0b"], ["app", "a"*5000]):
            with self.assertRaises(b.Error):
                b.connect(pinned, host, False, command)
        broker.assert_not_called()
        user, sid = host["user"], host["windows_sid"]
        good = user + "\r\n" + sid + "\r\n"
        for code, stdout in [(0, good), (1, good), (0, good.replace(user, "other")), (0, good.upper()),
                             (0, good.replace("-500", "-501")), (0, user + "\n0\n"), (0, good + "junk\n")]:
            with patch.object(b.subprocess, "run", return_value=types.SimpleNamespace(
                    returncode=code, stdout=stdout)) as run:
                if stdout == good and not code:
                    self.assertEqual(b.connect(pinned, host, True, []), 0)
                    self.assertIn(sid, sys.stdout.getvalue())
                else:
                    with self.assertRaisesRegex(b.Error, "SID mismatch"):
                        b.connect(pinned, host, True, [])
                args = run.call_args.args[0]
                self.assertIn("StrictHostKeyChecking=yes", args)
                self.assertIn("HostKeyAlgorithms=ssh-ed25519", args)
                self.assertEqual(args[-4:-1], ["-l", user, host["address"]])
                self.assertEqual(args[-1], b.encoded_powershell(b._WINDOWS_DOCTOR))
                script = base64.b64decode(args[-1].split()[-1], validate=True).decode("utf-16le")
                for part in ("WindowsIdentity]::GetCurrent()", "[Environment]::MachineName", ".User.Value"):
                    self.assertIn(part, script)
                for forbidden in ("id -un", user, sid):
                    self.assertNotIn(forbidden, script)
        domain_host = dict(host, user="lab\\" + user)
        for actual in (domain_host["user"], "other\\" + user, user):
            result = types.SimpleNamespace(returncode=0, stdout=f"{actual}\n{sid}\n")
            with patch.object(b.subprocess, "run", return_value=result) as run:
                if actual == domain_host["user"]:
                    self.assertEqual(b.connect(pinned, domain_host, True, []), 0)
                else:
                    with self.assertRaisesRegex(b.Error, "SID mismatch"):
                        b.connect(pinned, domain_host, True, [])
                self.assertEqual(run.call_args.args[0][-4:-1], ["-l", domain_host["user"], host["address"]])
        params = ["tool.exe", "space here", "x;y", "a'\"b", "$env:PATH", "& exit 8", ""]
        with patch.object(b.subprocess, "call", return_value=17) as call:
            self.assertEqual(b.connect(pinned, host, False, []), 17)
            self.assertEqual(call.call_args.args[0][-3:], ["-l", user, host["address"]])
            self.assertEqual(b.connect(pinned, host, False, params), 17)
            text = call.call_args.args[0][-1]
            self.assertRegex(text, r"\Apowershell\.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand [a-zA-Z0-9+/]+=*\Z")
            script = base64.b64decode(text.split()[-1]).decode("utf-16le")
            for param in params[:-1]:
                self.assertNotIn(param, script)
                self.assertIn(b.b64(param.encode()), script)
            self.assertIn(b.b64(b.subprocess.list2cmdline(params[1:]).encode()), script)
            self.assertIn("UseShellExecute = $false", script)
            self.assertNotIn("Invoke-Expression", script)
        self.assertEqual(list(self.path.parent.iterdir()), [])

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

    def test_existing_login_selection(self):
        accounts = {name: types.SimpleNamespace(pw_name=name, pw_uid=uid, pw_dir=home, pw_shell="/bin/bash")
                    for name, uid, home in (("root", 0, "/root"), ("DevUser", 1001, "/home/DevUser"))}
        by_uid = {u.pw_uid: u for u in accounts.values()}
        pwd = types.SimpleNamespace(getpwuid=by_uid.__getitem__, getpwnam=accounts.__getitem__)
        self.setup_patch(b, "sys", types.SimpleNamespace(platform="linux"))
        with patch.dict(sys.modules, {"pwd": pwd}), patch.object(b.os, "geteuid", return_value=0, create=True), \
                patch.object(b.os, "getuid", return_value=0, create=True), patch.dict(b.os.environ, {}, clear=True):
            self.assertEqual(b.enrollment_account()["user"], "root")
            self.assertEqual(b.enrollment_account("DevUser")["uid"], 1001)
            with self.assertRaises(b.Error):
                b.enrollment_account("unknown")
            with self.assertRaises(b.Error):
                b.enrollment_account("bad.name")
            b.os.environ.update(SUDO_USER="DevUser", SUDO_UID="1001")
            self.assertEqual(b.enrollment_account()["user"], "DevUser")
            self.assertEqual(b.enrollment_account("root")["uid"], 0)
            b.os.environ["SUDO_UID"] = "0"
            with self.assertRaises(b.Error):
                b.enrollment_account()
            with patch.object(b.os, "geteuid", return_value=1001):
                with self.assertRaises(b.Error):
                    b.enrollment_account("root")

    def test_existing_account_join_and_immutable_user(self):
        self.setup_patch(b.platform, "system", return_value="Linux")
        account = {"user": "DevUser", "uid": 1001, "home": "/home/DevUser"}
        self.setup_patch(b, "enrollment_account", return_value=account)
        self.setup_patch(b, "local_host_key", return_value=key())
        ident = dict(backend="file", key=key(), handle="unused")
        self.setup_patch(b, "identity", return_value=ident)
        reply = dict(id="a"*32, name="builder", mode="target", fingerprint=b.fingerprint(ident["key"]),
                     status="pending", user="DevUser")
        self.setup_patch(b, "request", return_value=reply)
        with patch.dict(b.os.environ, BAOGATE_URL="https://test.invalid"):
            self.assertEqual(b.main(["join", "--mode", "target", "--name", "builder",
                                     "--address", "192.0.2.20", "--user", "DevUser", "--wait", "0"]), 2)
            sent = b.request.call_args.args[1]
            self.assertEqual(sent["user"], "DevUser")
            self.assertNotIn("uid", sent)
            self.assertNotIn("home", sent)
            saved = json.loads(self.path.read_bytes())
            self.assertEqual(saved["local_account"], account)
            with self.assertRaises(b.Error):
                b.main(["join", "--user", "root"])
            with self.assertRaises(b.Error):
                b.validate_status(saved, dict(reply, user="root"))

    def test_linux_full_registration_and_initial_role(self):
        self.setup_patch(b.platform, "system", return_value="Linux")
        host, device = key(), key()
        self.setup_patch(b, "enrollment_account", return_value=dict(user="Alice", uid=1001, home="/home/Alice"))
        self.setup_patch(b, "local_host_key", return_value=host)
        self.setup_patch(b, "identity", return_value=dict(backend="file", key=device, handle="unused"))
        install = self.setup_patch(b, "target_account")
        self.setup_patch(b, "request")
        base = ["join", "--name", "node", "--address", "192.0.2.11", "--wait", "0"]
        with patch.dict(b.os.environ, BAOGATE_URL="https://test.invalid"):
            for flag, role in (([], "target"), (["--mode", "both"], "both"), (["--mode", "client"], "client")):
                reply = dict(id="d"*32, name="node", mode=role, role=role, fingerprint=b.fingerprint(device))
                trust = dict(user="Alice", principal="baogate-" + reply["id"], ca=key())
                b.request.side_effect = [dict(reply, status="pending"), dict(reply, status="installing", trust=trust),
                                         dict(reply, status="active")]
                self.assertEqual(b.main(base + flag), 2)
                expected = dict(op="join", name="node", mode=role, platform="Linux", user="Alice",
                                host_key=host, address="192.0.2.11", port=22)
                self.assertEqual(b.request.call_args.args[1], expected)
                self.assertEqual(b.main(["join", "--wait", "0"]), 0)
                self.assertEqual(b.request.call_args_list[-2].args[1], expected)
                self.assertEqual(b.request.call_args.args[1], {"op": "installed"})
                install.assert_called_once()
                self.assertEqual(install.call_args.args[2], trust)
                install.reset_mock()
                self.path.unlink()

    def test_client_only_is_not_an_ssh_enrollment(self):
        self.setup_patch(b.platform, "system", return_value="Linux")
        self.setup_patch(b, "enrollment_account", side_effect=AssertionError("No account handling"))
        self.setup_patch(b, "local_host_key", side_effect=AssertionError("No host key access"))
        self.setup_patch(b, "target_account", side_effect=AssertionError("No installation"))
        device = key()
        self.setup_patch(b, "identity", return_value=dict(backend="file", key=device, handle="unused"))
        reply = dict(id="c"*32, name="node", mode="client", role="client", fingerprint=b.fingerprint(device))
        self.setup_patch(b, "request", return_value=dict(reply, status="active"))
        with patch.dict(b.os.environ, BAOGATE_URL="https://test.invalid"):
            self.assertEqual(b.main(["join", "--name", "node", "--wait", "0"]), 0)
            self.assertIn("Client only", sys.stdout.getvalue())
            self.assertIn("--address HOST_IP", sys.stdout.getvalue())
            self.assertEqual(b.request.call_args.args[1], dict(op="join", name="node", mode="client", platform="Linux"))
            original = self.path.read_bytes()
            with self.assertRaisesRegex(b.Error, "existing identity"):
                b.main(["join", "--address", "192.0.2.12"])
            self.assertEqual(original, self.path.read_bytes())
            b.request.return_value = dict(reply, status="installing")
            with self.assertRaisesRegex(b.Error, "not enabled"):
                b.main(["join", "--wait", "0"])
            self.path.unlink()
            b.platform.system.return_value = "Windows"
            with self.assertRaisesRegex(b.Error, "Only Linux"):
                b.main(["join", "--name", "node", "--address", "192.0.2.12"])
            self.assertFalse(self.path.exists())
            b.identity.assert_called_once()

    def test_attached_device_preserves_inbound_or_paused_role(self):
        device = key()
        config = dict(id="f"*32, key=device, backend="file", server="https://test.invalid",
                      join=dict(op="join", name="imported", mode="client", platform="Linux", attach_host_key=key()))
        b.save(self.path, config, initial=True)
        request = self.setup_patch(b, "request")
        with patch.dict(b.os.environ, BAOGATE_URL=config["server"]):
            for role in ("off", "target"):
                request.return_value = dict(id=config["id"], name="imported", mode="client", role=role,
                                            status="active", fingerprint=b.fingerprint(device))
                self.assertEqual(b.main(["status"]), 0)
                self.assertIn("Attachment keeps the existing role", sys.stdout.getvalue())
                with self.assertRaisesRegex(b.Error, "cannot initiate"):
                    b.main(["list"])

    def test_non_json_gateway_failures_are_redacted_and_never_retried(self):
        with patch.object(b.ssl, "create_default_context"), patch.object(b.http.client, "HTTPSConnection") as conn:
            for status, content in ((502, b"<html>private-debug</html>"), (403, b"private-debug"),
                                    (200, b"private-debug"), (200, b"\xff\xfe")):
                conn.reset_mock()
                response = conn.return_value.getresponse.return_value
                response.status = status
                response.read.return_value = content
                with self.assertRaisesRegex(b.Error, "HTTP %d" % status) as exc:
                    post_once("https://test.invalid", "challenge", {})
                self.assertNotIn("private-debug", str(exc.exception))
                conn.return_value.request.assert_called_once()
                conn.return_value.close.assert_called_once()

    def test_existing_account_policy(self):
        root = {"user": "root", "uid": 0, "home": "/root"}
        allowed = SSHD + "permitrootlogin prohibit-password\n"
        b.sshd_policy(allowed, root)
        b.sshd_policy(allowed.replace(".ssh/authorized_keys", "%h/.ssh/authorized_keys"), root)
        b.sshd_policy(allowed.replace(".ssh/authorized_keys", ".ssh/authorized_keys .ssh/authorized_keys2"), root)
        for keys in ("/root/.ssh/authorized_keys", "/etc/ssh/shared_keys",
                     ".ssh/authorized_keys /root/.ssh/authorized_keys",
                     ".ssh/authorized_keys .ssh/other", ".ssh/authorized_keys2"):
            with self.subTest(keys=keys), self.assertRaisesRegex(b.Error, "per-user"):
                b.sshd_policy(allowed.replace(".ssh/authorized_keys", keys), root)
        for blocked in (allowed.replace("prohibit-password", "no"), allowed.replace(".ssh/", ".other/"),
                        allowed + "forcecommand internal-sftp\n", allowed + "denyusers root\n"):
            with self.assertRaises(b.Error):
                b.sshd_policy(blocked, root)

    def test_existing_trust_preserves_keys_and_never_deletes_user(self):
        h = row()
        account = {"user": "root", "uid": 0, "home": "/root"}
        config = dict(id=h["id"], local_account=account,
                      join=dict(mode="target", host_key=h["host_key"], user="root"))
        trust = {"user": "root", "principal": h["principal"], "ca": h["ca"]}
        self.setup_patch(b, "enrollment_account", return_value=account)
        self.setup_patch(b, "local_host_key", return_value=h["host_key"])
        self.setup_patch(b, "check_sshd")
        self.setup_patch(b, "sys", types.SimpleNamespace(platform="linux"))
        self.setup_patch(b, "save")
        original = b"# Original entry\r\n" + key().encode() + b" admin"
        data = [original]

        def edit(user, path, change):
            self.assertEqual(user, account)
            data[0] = change(data[0])

        self.setup_patch(b, "edit_authorized_keys", side_effect=edit)
        with self.assertRaises(b.Error):
            b.target_account(config, self.path, dict(trust, user="someone"))
        b.edit_authorized_keys.assert_not_called()
        b.target_account(config, self.path, trust)
        self.assertTrue(data[0].startswith(original + b"\nrestrict,pty,cert-authority,principals="))
        installed = data[0]
        b.target_account(config, self.path, trust)
        self.assertEqual(data[0], installed)
        with patch.object(b.os, "geteuid", return_value=0, create=True):
            data[0] = installed.replace(b"restrict,pty", b"pty")
            with self.assertRaises(b.Error):
                b.target_account(config, self.path, trust, remove=True)
            data[0] = installed
            b.target_account(config, self.path, trust, remove=True)
            self.assertEqual(data[0], original)
            data[0] = installed + b"# Subsequent independent entry\n"
            b.target_account(config, self.path, trust, remove=True)
            self.assertEqual(data[0], original + b"\n# Subsequent independent entry\n")
        b.subprocess.run.assert_not_called()

    def test_account_file_backup_and_race_checks(self):
        # Simulated openat descriptors let this Linux-only path run on Windows.
        account = dict(user="DevUser", uid=1001, home="/home/DevUser")
        fake = Mock(O_RDONLY=0, O_WRONLY=1, O_NOFOLLOW=2, O_DIRECTORY=4, O_NONBLOCK=8,
                    O_EXCL=16, O_CREAT=32, path=b.os.path)
        fake.open.side_effect = lambda name, *a, **kw: {
            "/": 1, "home": 2, "DevUser": 3, ".ssh": 4, "authorized_keys": 5}.get(name, 6)
        snapshots = {i: types.SimpleNamespace(st_uid=0 if i < 3 else 1001, st_gid=1001,
                     st_mode=0o40700 if i < 5 else 0o100600, st_ino=i, st_dev=1, st_nlink=1,
                     st_size=3, st_ctime_ns=7) for i in range(1, 7)}
        fake.fstat.side_effect = snapshots.__getitem__
        fake.stat.side_effect = lambda name, **kw: snapshots[5 if name == "authorized_keys" else 6]
        fake.fdopen.side_effect = lambda fd, mode: io.BytesIO(b"old" if fd == 5 else b"")
        fake.listxattr.return_value = []
        locked = Mock(LOCK_EX=1, LOCK_NB=2)
        with patch.object(b, "os", fake), patch.dict(sys.modules, {"fcntl": locked}), \
                patch.object(b, "private_check"), patch.object(b, "exclusive") as backup:
            def change():
                b.edit_authorized_keys(account, self.path, lambda raw: raw + b"\nentry\n")
            change()
            self.assertEqual(backup.call_args.args[1], b"old")
            self.assertEqual(backup.call_args.args[0].parent, self.path.parent)
            fake.fchown.assert_called_once_with(6, 1001, 1001)
            fake.fchmod.assert_called_once_with(6, 0o600)
            self.assertEqual(fake.replace.call_args.args[1], "authorized_keys")
            self.assertEqual(fake.replace.call_args.kwargs, dict(src_dir_fd=4, dst_dir_fd=4))
            snapshots[5].st_nlink = 2
            with self.assertRaises(b.Error):
                change()
            snapshots[5].st_nlink = 1
            snapshots[3].st_mode = 0o40777
            with self.assertRaises(b.Error):
                change()
            snapshots[3].st_mode = 0o40700
            fake.stat.side_effect = lambda *a, **kw: snapshots[6]
            with self.assertRaisesRegex(b.Error, "Concurrent"):
                change()
            self.assertEqual(fake.replace.call_count, 1)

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
