"""Synthetic offline recovery tests. No real Docker calls, keys or site data."""
import ast
from contextlib import closing
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("recover", ROOT / "deploy" / "recover.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def schema():
    # Extract only the schema literal. Importing server.py would start site initialization.
    tree = ast.parse((ROOT / "server.py").read_text(encoding="utf-8"))
    return next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                and getattr(n.targets[0], "id", None) == "SCHEMA")


class Guards(unittest.TestCase):
    def test_permission_checks(self):
        info = SimpleNamespace(st_uid=0, st_gid=r.BROKER, st_mode=0o100440)
        r.ownership(info, 0, 0o440, r.BROKER)
        for field, unsafe in (("st_mode", 0o100660), ("st_uid", 23), ("st_gid", 42)):
            with patch.object(info, field, unsafe), self.assertRaises(r.RecoveryError):
                r.ownership(info, 0, 0o440, r.BROKER)

    def test_piped_input_rejected(self):
        with patch.object(r.sys, "platform", "linux"), patch.object(r.sys, "stdin", io.StringIO()), \
                patch.object(r.os, "geteuid", create=True, return_value=0), self.assertRaises(r.RecoveryError):
            r.require_terminal()


class Recovery(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.site, self.copy = Path(folder.name) / "site", Path(folder.name) / "copy"
        (self.site / "data").mkdir(parents=True)
        (self.site / "config").mkdir()
        for name in ("data/issuer.pem", "config/ca.pub", "config/seed.json", "issuer.pub", r.BOOTSTRAP):
            (self.site / name).write_text("synthetic-" + name, encoding="utf-8")
        (self.site / "compose.json").write_text(
            '{"services":{"app":{"environment":{"BAOGATE_LOGIN":"passkey"}}}}', encoding="utf-8")
        self.db = self.site / r.DB
        with closing(sqlite3.connect(self.db)) as con:
            con.executescript(schema())
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript("""
                INSERT INTO admin VALUES (1,'synthetic','public',1);
                INSERT INTO sessions VALUES ('digest','nonce',9999999999);
                INSERT INTO flows VALUES ('one','setup','binding','challenge',9999999999);
                INSERT INTO flows VALUES ('two','device','binding','challenge',9999999999);
                INSERT INTO devices(id,name,mode,platform,status,created) VALUES
                 ('d1','client','client','Linux','active',1),('d2','target','target','Linux','active',1);
                INSERT INTO grants VALUES ('d1','d2');
                INSERT INTO ssh_accounts VALUES ('a1','d2','operator',1), ('a2','d2','deploy',1);
                INSERT INTO account_grants VALUES ('d1','a1');
                INSERT INTO events VALUES (1,1,'setup','owner');
                INSERT INTO flags VALUES ('imported','1');
                INSERT INTO limits VALUES ('example',1,1);
            """)
        shutil.copytree(self.site, self.copy)
        self.before = self.state()
        self.docker = self.replace(r.subprocess, "run", return_value=SimpleNamespace(
            stdout="gateway exited\napp exited\nopenbao exited\n"))
        self.replace(r, "ownership")
        self.replace(r, "private_hash")
        self.replace(r, "fsync_dir")

    def replace(self, obj, name, **kwargs):
        mock = patch.object(obj, name, **kwargs)
        self.addCleanup(mock.stop)
        return mock.start()

    def state(self, path=None):
        with closing(sqlite3.connect(path or self.db)) as con:
            return {name: con.execute("SELECT * FROM " + name).fetchall() for name in
                    ("admin", "sessions", "flows", "devices", "grants", "flags", "limits", "events",
                     "ssh_accounts", "account_grants")}

    def test_preserves_devices_and_keys(self):
        r.preflight(self.site, self.copy)
        self.assertEqual(self.state(), self.before)
        code = r.rotate(self.site)
        after = self.state()
        for field in ("devices", "grants", "ssh_accounts", "account_grants", "flags", "limits"):
            self.assertTrue(self.before[field])
            self.assertEqual(self.before[field], after[field])
        for field in ("admin", "sessions", "flows"):
            self.assertFalse(after[field])
        self.assertEqual(self.before["events"], after["events"][:-1])
        self.assertEqual(after["events"][-1][2], "admin_reset")
        self.assertEqual(self.state(self.copy / r.DB), self.before)
        for name in ("data/issuer.pem", "config/ca.pub", "config/seed.json", "issuer.pub"):
            self.assertEqual((self.site / name).read_bytes(), (self.copy / name).read_bytes())
        self.assertEqual((self.site / r.BOOTSTRAP).read_text(), hashlib.sha256(code.encode()).hexdigest())
        self.assertNotIn(code, repr(after))
        self.assertNotIn(code.encode(), self.db.read_bytes())
        with self.assertRaises(r.RecoveryError):
            r.preflight(self.site, self.copy)

    def test_preview_and_cancellation(self):
        args = ["recover.py", str(self.site), "--backup", str(self.copy)]
        self.replace(r, "require_terminal")
        self.replace(r.os, "umask")
        self.replace(r.sys, "stdout", new=io.StringIO())
        self.replace(r.sys, "stderr", new=io.StringIO())
        with patch.object(r.sys, "argv", args):
            self.assertEqual(r.main(), 0)
        with patch.object(r.sys, "argv", [*args, "--apply"]), patch("builtins.input", return_value="NO") as prompt:
            self.assertEqual(r.main(), 1)
            prompt.assert_called_once()
        self.assertEqual(self.state(), self.before)
        self.assertEqual((self.site / r.BOOTSTRAP).read_bytes(), (self.copy / r.BOOTSTRAP).read_bytes())

    def test_unbound_site_can_reissue_lost_code(self):
        (self.site / r.BOOTSTRAP).unlink()
        first = r.rotate(self.site)
        second = r.rotate(self.site)
        self.assertNotEqual(first, second)
        self.assertEqual((self.site / r.BOOTSTRAP).read_text(), hashlib.sha256(second.encode()).hexdigest())
        self.assertFalse(self.state()["admin"])

    def test_failed_hash_replacement_rolls_back(self):
        with patch.object(r.os, "replace", side_effect=OSError("simulated I/O error")):
            with self.assertRaises(OSError):
                r.rotate(self.site)
        self.assertEqual(self.state(), self.before)
        self.assertEqual((self.site / r.BOOTSTRAP).read_bytes(), (self.copy / r.BOOTSTRAP).read_bytes())
        self.assertEqual(list((self.site / "config").glob(".recovery-*")), [])

    def test_interrupted_after_hash_rolls_back_sql(self):
        with patch.object(r, "fsync_dir", side_effect=OSError("simulated failure")):
            with self.assertRaises(OSError):
                r.rotate(self.site)
        self.assertEqual(self.state(), self.before)
        self.assertNotEqual((self.site / r.BOOTSTRAP).read_bytes(), (self.copy / r.BOOTSTRAP).read_bytes())

    def test_stale_or_shared_backup_rejected(self):
        with self.assertRaises(r.RecoveryError):
            r.preflight(self.site, self.site)
        (self.copy / r.BOOTSTRAP).write_text("stale")
        with self.assertRaises(r.RecoveryError):
            r.preflight(self.site, self.copy)
        self.assertEqual(self.state(), self.before)

    def test_live_or_unknown_stack_rejected(self):
        for output in ("", "app exited\n", "app running\ngateway exited\n",
                       "app exited\ngateway exited\nopenbao paused\n"):
            self.docker.return_value.stdout = output
            with self.assertRaises(r.RecoveryError):
                r.preflight(self.site, self.copy)
        self.assertEqual(self.state(), self.before)

    def test_unknown_schema_and_missing_database_rejected(self):
        with closing(sqlite3.connect(self.db)) as con:
            con.execute("CREATE TABLE other(id INTEGER)")
        with self.assertRaises(r.RecoveryError):
            r.rotate(self.site)
        self.assertEqual(self.state(), self.before)
        self.db.unlink()
        with self.assertRaises(sqlite3.Error):
            r.rotate(self.site)
        self.assertFalse(self.db.exists())

    def test_pre_account_schema_still_supported_without_migration(self):
        with closing(sqlite3.connect(self.db)) as con:
            con.executescript("DROP TABLE account_grants; DROP TABLE ssh_accounts;")
        r.rotate(self.site)
        with closing(sqlite3.connect(self.db)) as con:
            self.assertFalse(con.execute("SELECT * FROM admin").fetchall())
            self.assertEqual(con.execute("SELECT * FROM grants").fetchall(), self.before["grants"])
            self.assertFalse(con.execute("""SELECT 1 FROM sqlite_schema WHERE name IN
                                          ('ssh_accounts','account_grants')""").fetchall())

    def test_incomplete_or_unknown_account_schema_rejected_before_reset(self):
        for statement in ("DROP TABLE account_grants", "CREATE TABLE account_grants(client, other)"):
            with closing(sqlite3.connect(self.db)) as con:
                con.execute(statement)
            with self.assertRaises(r.RecoveryError):
                r.rotate(self.site)
            with closing(sqlite3.connect(self.db)) as con:
                for name in ("admin", "sessions", "flows", "events", "ssh_accounts"):
                    self.assertEqual(con.execute("SELECT * FROM " + name).fetchall(), self.before[name])
            self.assertEqual((self.site / r.BOOTSTRAP).read_bytes(), (self.copy / r.BOOTSTRAP).read_bytes())

    def test_hardlinks_rejected(self):
        saved = self.copy / "config/ca.pub"
        saved.unlink()
        os.link(self.site / "config/ca.pub", saved)
        with self.assertRaises(r.RecoveryError):
            r.preflight(self.site, self.copy)

    def test_lock_contention_does_not_publish(self):
        with closing(sqlite3.connect(self.db)) as other:
            other.execute("BEGIN IMMEDIATE")
            with self.assertRaises(sqlite3.OperationalError):
                r.rotate(self.site)
        self.assertEqual(self.state(), self.before)
        self.assertEqual((self.site / r.BOOTSTRAP).read_bytes(), (self.copy / r.BOOTSTRAP).read_bytes())


if __name__ == "__main__":
    unittest.main()
