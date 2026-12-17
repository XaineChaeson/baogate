"""Offline plan checks. Run python3 -I deploy/test_site.py."""
from argparse import Namespace
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

module = runpy.run_path(str(Path(__file__).with_name("site.py")))
plan = module["plan"]


def make(**changes):
    args = dict(domain="gate.example.org", bind="192.0.2.1", allow=["192.0.2.0/24"],
                site=Path("/srv/site"), network="172.31.242.0/28", bao_url=None, source=None, bao_ca=None)
    return plan(Namespace(**{**args, **changes}))


class SiteTests(unittest.TestCase):
    def test_local(self):
        stack, conf = make()
        services = json.loads(json.dumps(stack))["services"]
        self.assertTrue(stack["networks"]["private"]["internal"])
        self.assertEqual(services["gateway"]["ports"], ["192.0.2.1:443:8443"])
        self.assertIn("allow 192.0.2.0/24;", conf)
        self.assertIn("deny all;", conf)
        self.assertIn("proxy_set_header X-Real-IP $remote_addr;", conf)
        self.assertNotIn("@", conf)
        for name, service in services.items():
            self.assertTrue(service["read_only"])
            self.assertEqual(service["cap_drop"], ["ALL"])
            if name != "gateway":
                self.assertNotIn("ports", service)
            if name not in ("gateway", "keygen"):
                self.assertEqual(list(service["networks"]), ["private"])
        self.assertEqual(services["keygen"]["network_mode"], "none")
        self.assertNotIn("networks", services["keygen"])
        self.assertEqual(services["keygen"]["volumes"], ["./data:/data"])
        self.assertEqual(services["keygen"]["command"][:2], ["python", "-c"])
        for name in ("keygen", "app", "installer"):
            self.assertEqual(services[name]["pull_policy"], "never")
        self.assertIn("./config:/config:ro", services["app"]["volumes"])
        self.assertNotIn("/data", str(services["installer"]["volumes"]))
        env = services["app"]["environment"]
        self.assertEqual(env["BAOGATE_PROXY"], services["gateway"]["networks"]["private"]["ipv4_address"])
        self.assertIn(services["app"]["networks"]["private"]["ipv4_address"] + "/32",
                      services["installer"]["command"])
        self.assertEqual(env["BAO_ADDR"], "https://openbao:8200")
        self.assertEqual(env["BAOGATE_LOGIN"], "passkey")
        self.assertIn("SSL_CERT_FILE", env)

    def test_static_addresses(self):
        stack, _ = make(network="10.15.1.64/28")
        pool, = stack["networks"]["private"]["ipam"]["config"]
        usable = set(map(str, ipaddress.IPv4Network(pool["subnet"]).hosts()))
        usable.remove(pool["gateway"])
        for name in ("app", "gateway", "openbao", "installer"):
            usable.remove(stack["services"][name]["networks"]["private"]["ipv4_address"])

    def test_prepare_and_provision_cli(self):
        stack, _ = make()
        main = module["main"]
        run = module["operate"]
        with tempfile.TemporaryDirectory() as folder:
            site = Path(folder).resolve()
            (site / "compose.json").write_text(json.dumps(stack))
            with patch.object(os, "geteuid", return_value=0, create=True), patch.object(os, "umask"), \
                 patch.object(sys, "platform", "linux"), patch.object(Path, "lstat",
                    return_value=Namespace(st_uid=0, st_mode=0o700)), \
                 patch.dict(run.__globals__, build=lambda _: None, save=lambda path, key: path.write_bytes(key)), \
                 patch.object(subprocess, "run", return_value=Namespace(stdout=b"-----BEGIN PUBLIC KEY-----")) as call:
                for args in (["prepare"], ["provision", "--user", "installer"],
                             ["compose", "exec", "openbao", "bao", "operator", "init", "-key-shares=5"]):
                    with patch.object(sys, "argv", ["site.py", str(site), *args]):
                        main()
            commands = [c.args[0][8:] for c in call.call_args_list]
            self.assertEqual(commands[0], ["config", "--quiet"])
            self.assertEqual(commands[1], ["run", "--rm", "-T", "--no-deps", "keygen"])
            self.assertEqual(commands[2], ["up", "-d", "openbao"])
            self.assertEqual(commands[3], ["run", "--rm", "--no-deps", "installer",
                                            *stack["services"]["installer"]["command"], "--user", "installer"])
            self.assertEqual(commands[4], ["exec", "openbao", "bao", "operator", "init", "-key-shares=5"])

    def test_external(self):
        for ca in (None, Path("public.pem")):
            stack, _ = make(bao_url="https://bao.example.org:8200", source="198.51.100.1/32", bao_ca=ca)
            services = stack["services"]
            self.assertNotIn("openbao", services)
            self.assertIn("198.51.100.1/32", services["installer"]["command"])
            for name in ("app", "installer"):
                self.assertIn("egress", services[name]["networks"])
                self.assertEqual("SSL_CERT_FILE" in services[name]["environment"], bool(ca))
            self.assertNotIn("private", services["installer"]["networks"])

    def test_bad_inputs(self):
        for kwargs in (dict(domain="gateway"), dict(domain="gate.example.org;"),
                       dict(network="172.31.242.0/24"), dict(bind="0.0.0.0"),
                       dict(network="0.0.0.0/28"), dict(network="192.0.2.16/28"),
                       dict(bao_url="https://bao.example.org:90000", source="198.51.100.1/32"),
                       dict(allow=["0.0.0.0/0"]), dict(bao_url="https://bao.example.org"),
                       dict(bao_url="http://bao.example.org", source="198.51.100.1/32"),
                       dict(bao_url="https://bao.example.org", source="198.51.100.0/24")):
            with self.subTest(kwargs=kwargs), self.assertRaises(SystemExit):
                make(**kwargs)


class OIDCSiteTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.site = folder / "site"
        self.config = self.site / "config"
        self.config.mkdir(parents=True)
        for folder_name in ("data", "tls"):
            (self.site / folder_name).mkdir()
        for name in ("config/ca.pub", "config/seed.json", "tls/fullchain.pem", "tls/privkey.pem"):
            (self.site / name).write_text("synthetic")
        self.url = "https://bao.example.org"
        self.doc = dict(url=self.url, provider="baogate", client_id="synthetic-client",
                        subject="12345678-1234-1234-1234-123456789abc")
        self.source = folder / "config.json"
        self.source.write_text(json.dumps(self.doc))
        self.compose = self.site / "compose.json"
        self.compose.write_text(json.dumps(make(bao_url=self.url, source="192.0.2.15/32")[0]))
        self.target = self.config / "oidc.json"
        self.pin = module["OIDC_PIN"]
        original = Path.lstat

        def trusted(path):
            info = original(path)
            mode = (stat.S_IFDIR | (0o700 if path == self.site else 0o750)
                    if stat.S_ISDIR(info.st_mode) else stat.S_IFREG | 0o440)
            return Namespace(st_uid=0, st_gid=101 if path.parent.name == "tls" else 18321,
                             st_mode=mode, st_dev=info.st_dev, st_ino=info.st_ino,
                             st_size=info.st_size, st_nlink=info.st_nlink)

        def local_publish(path, data, *, replace=False):
            with path.open("wb" if replace else "xb") as out:
                out.write(data)

        self.run_action = module["operate"]
        stack.enter_context(patch.object(Path, "lstat", trusted))
        stack.enter_context(patch.object(os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), create=True))
        stack.enter_context(patch.dict(self.run_action.__globals__, publish=local_publish))
        self.docker = stack.enter_context(patch.object(subprocess, "run", return_value=Namespace(stdout=b"")))

    def action(self, name, **kwargs):
        return self.run_action(Namespace(action=name, site=self.site, file=self.source, **kwargs))

    def test_configure_start_and_check(self):
        with self.assertRaises(SystemExit):
            self.action("up")
        before = json.loads(self.compose.read_text())
        self.action("configure-oidc")
        self.action("configure-oidc")
        self.docker.assert_not_called()
        after = json.loads(self.compose.read_text())
        app = after["services"]["app"]
        self.assertEqual(app["environment"]["BAOGATE_LOGIN"], "oidc")
        self.assertIn(self.pin, app["labels"])
        self.assertNotIn(self.doc["subject"], self.compose.read_text())
        self.assertEqual(after["services"]["installer"], before["services"]["installer"])
        self.assertEqual(json.loads(self.target.read_text()), self.doc)
        self.assertFalse((self.config / "bootstrap.sha256").exists())
        self.action("up")
        self.action("check")
        self.assertEqual(self.docker.call_args_list[0].args[0][-3:], ["up", "-d", "--wait"])
        self.assertEqual(self.docker.call_args_list[1].args[0][-1], "oidc")
        with self.assertRaises(SystemExit):
            self.action("setup-code")

    def test_reject_local_and_preexisting_login(self):
        old = self.compose.read_text()
        self.compose.write_text(json.dumps(make()[0]))
        with self.assertRaises(SystemExit):
            self.action("configure-oidc")
        self.compose.write_text(old)
        for name in ("config/bootstrap.sha256", "data/state.sqlite3"):
            (self.site / name).touch()
            with self.assertRaises(SystemExit):
                self.action("configure-oidc")
            (self.site / name).unlink()
        (self.config / "seed.json").unlink()
        with self.assertRaises(SystemExit):
            self.action("configure-oidc")
        self.assertFalse(self.target.exists())
        self.docker.assert_not_called()

    def test_untrusted_inputs_rejected(self):
        saved = self.compose.read_bytes()
        for delta in ({"url": "http://bao.example.org"}, {"url": "https://other.example.org"},
                      {"provider": "../other"}, {"client_id": "x"}, {"subject": "owner"},
                      {"client_secret": "unexpected"}, {"backchannel": "http://openbao:8200"}):
            self.source.write_text(json.dumps({**self.doc, **delta}))
            with self.assertRaises(SystemExit):
                self.action("configure-oidc")
        self.source.write_text('{"url":"x",' + json.dumps(self.doc)[1:])
        with self.assertRaises(SystemExit):
            self.action("configure-oidc")
        self.assertFalse(self.target.exists())
        self.assertEqual(saved, self.compose.read_bytes())

    def test_fail_closed_and_resume(self):
        self.action("configure-oidc")
        self.target.unlink()
        with self.assertRaises(FileNotFoundError):
            self.action("up")
        self.source.write_text(json.dumps(dict(self.doc, provider="other")))
        with self.assertRaises(SystemExit):
            self.action("configure-oidc")
        self.source.write_text(json.dumps(self.doc))
        self.action("configure-oidc")
        self.target.write_text(json.dumps(dict(self.doc, provider="other")))
        with self.assertRaises(SystemExit):
            self.action("up")
        stack = json.loads(self.compose.read_text())
        stack["services"]["app"]["environment"]["BAOGATE_LOGIN"] = "passkey"
        self.compose.write_text(json.dumps(stack))
        for action in ("setup-code", "up", "check"):
            with self.assertRaises(SystemExit):
                self.action(action)
        self.docker.assert_not_called()

    def test_recovery_guard(self):
        recovery = runpy.run_path(str(Path(__file__).with_name("recover.py")))
        check = recovery["require_passkey"]
        check(self.site)
        self.action("configure-oidc")
        with self.assertRaises(recovery["RecoveryError"]):
            check(self.site)
        self.target.unlink()
        with self.assertRaises(recovery["RecoveryError"]):
            check(self.site)


if __name__ == "__main__":
    unittest.main()
