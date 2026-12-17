"""Local Windows ACL compatibility tests. Only empty temporary files are used."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("acl_client", Path(__file__).resolve().parents[1] / "client/baogate.py")
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


@unittest.skipUnless(os.name == "nt", "Requires Windows PowerShell")
class WindowsAcl(unittest.TestCase):
    def test_ephemeral_openssh_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.assertEqual(client.windows("acl-init", str(folder)), "private")
            private = client.ed25519.Ed25519PrivateKey.generate()
            key = folder / "key"
            client.exclusive(key, private.private_bytes(client.fmt.Encoding.PEM,
                             client.fmt.PrivateFormat.OpenSSH, client.fmt.NoEncryption()))
            result = subprocess.run([str(client.system_directory() / "OpenSSH/ssh-keygen.exe"),
                                     "-y", "-f", str(key)], stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.decode().strip(), client.public(private.public_key()))

    def test_owner_rights_and_shared_acl(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            folder = Path(tmp) / "BaoGate"
            folder.mkdir(mode=0o700)
            path = folder / "device.json"
            path.write_bytes(b"{}")
            exe = str(client.system_directory() / "WindowsPowerShell/v1.0/powershell.exe")

            def evaluate(script):
                result = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script],
                                        cwd=tmp, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0)
                return result.stdout

            evaluate(r"""
$ErrorActionPreference = 'Stop'
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
$acl.SetAccessRuleProtection($true,$false)
foreach($value in 'S-1-3-4','S-1-5-18','S-1-5-32-544') {
    $sid = [Security.Principal.SecurityIdentifier]::new($value)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
[IO.DirectoryInfo]::new('BaoGate').SetAccessControl($acl)
""")
            snapshot = (r"[IO.DirectoryInfo]::new('BaoGate').GetAccessControl().Sddl; "
                        r"[IO.FileInfo]::new('BaoGate\device.json').GetAccessControl().Sddl")
            before = evaluate(snapshot)
            self.assertEqual(path, client.private_path(create=True))
            self.assertEqual(path, client.private_path())
            self.assertTrue(before == evaluate(snapshot), "Existing ACL must be unchanged")
            evaluate(r"""
$ErrorActionPreference = 'Stop'
$file = [IO.FileInfo]::new('BaoGate\device.json')
$acl = $file.GetAccessControl()
$sid = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'Read','Allow'))
$file.SetAccessControl($acl)
""")
            with self.assertRaisesRegex(client.Error, "ACL"):
                client.private_path()

    def test_new_private_directory(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            with self.assertRaises(client.Error):
                client.private_path()
            self.assertFalse((Path(tmp) / "BaoGate").exists())
            path = client.private_path(create=True)
            path.write_bytes(b"{}")
            self.assertEqual(path, client.private_path())


if __name__ == "__main__":
    unittest.main()
