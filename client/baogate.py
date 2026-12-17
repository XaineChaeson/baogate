#!/usr/bin/env python3
"""BaoGate device client. Python 3.9+, cryptography >= 41, OpenSSH >= 8.5."""
import argparse
import base64
from contextlib import ExitStack
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import secrets
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization as fmt
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa


class Error(Exception):
    pass


def check(value, message):
    if not value:
        raise Error(message)


NAME = r"[a-z][a-z0-9-]{0,39}"
LOGIN = r"[A-Za-z_][A-Za-z0-9_-]{0,31}"
WINDOWS_LOGIN = r"(?:(?!azuread\\)[a-z0-9][a-z0-9-]{0,14}(?<!-)\\)?[a-z_][a-z0-9_.-]{0,19}(?<!\.)"
WINDOWS_SID = r"S-1-5-21(?:-(?:0|[1-9][0-9]{0,9})){3}-[1-9][0-9]{0,9}"
ID = r"[a-f0-9]{32}"
USER = "baogate"
HOME = Path("/var/lib/baogate/target")
HOST_FILE = Path("/etc/ssh/ssh_host_ed25519_key.pub")
ROLES = {
    "client": "may initiate connections to granted targets",
    "target": "may receive connections only",
    "both": "may initiate and receive connections",
    "off": "paused, connections disabled",
}


def b64(data):
    return base64.b64encode(data).decode("ascii")


def public(key):
    return key.public_bytes(fmt.Encoding.OpenSSH, fmt.PublicFormat.OpenSSH).decode("ascii")


def check_key(key, allow_rsa=False):
    obj = fmt.load_ssh_public_key(key.encode("ascii"))
    check(public(obj) == key and (isinstance(obj, ed25519.Ed25519PublicKey) or
          (allow_rsa and isinstance(obj, rsa.RSAPublicKey) and obj.key_size >= 2048)),
          "Unexpected SSH key format or algorithm")
    return key


def fingerprint(key):
    wire = base64.b64decode(check_key(key, True).split()[1], validate=True)
    return "SHA256:" + b64(hashlib.sha256(wire).digest()).rstrip("=")


def signing_input(nonce, body):
    check(isinstance(nonce, str) and re.fullmatch(r"[!-~]{1,1024}", nonce), "Invalid challenge")
    return b"baogate-v1\n" + nonce.encode("ascii") + b"\n" + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def system_directory():
    import ctypes
    buf = ctypes.create_unicode_buffer(32768)
    n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    check(0 < n < len(buf), "Cannot resolve Windows system directory")
    return Path(buf.value)


def ssh_executable():
    if os.name == "nt":
        return str(system_directory() / "OpenSSH/ssh.exe")
    return "/usr/bin/ssh"


# Fixed PowerShell source. Only JSON data goes over stdin. No user-provided
# script, certificate store, plaintext key file or key-bearing argv.
_WINDOWS = r"""
$ErrorActionPreference = 'Stop'
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
$data = [Convert]::FromBase64String($req.data)
if ($req.op -in 'acl-init','acl-check') {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $dir = [IO.DirectoryInfo]::new($req.name)
    if (!$dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid folder' }
    if ($req.op -eq 'acl-init') {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($sid)
        $acl.SetAccessRuleProtection($true,$false)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
        $dir.SetAccessControl($acl)
    }
    $items = @($dir)
    $file = [IO.FileInfo]::new([IO.Path]::Combine($dir.FullName,'device.json'))
    if ($file.Exists) { $items += $file }
    foreach ($item in $items) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Invalid path' }
        $acl = $item.GetAccessControl()
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) { throw 'Unexpected owner' }
        $seen = $false
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow') {
                $who = $rule.IdentityReference.Value
                # Some private Windows directories grant OWNER RIGHTS instead
                # of a literal user SID. Each item's owner was verified above.
                if ($who -notin $sid.Value,'S-1-3-4','S-1-5-18','S-1-5-32-544') { throw 'Shared state' }
                if (($who -in $sid.Value,'S-1-3-4') -and
                    !($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) {
                    $seen = $true
                }
            }
        }
        if (!$seen) { throw 'Missing private access' }
    }
    [Console]::Write('private')
    exit 0
}
if ($req.op -in 'protect','unprotect') {
    Add-Type -AssemblyName System.Security
    if ($req.op -eq 'protect') {
        $result = [Security.Cryptography.ProtectedData]::Protect($data,$null,'CurrentUser')
    } else {
        $result = [Security.Cryptography.ProtectedData]::Unprotect($data,$null,'CurrentUser')
    }
    [Console]::Write([Convert]::ToBase64String($result))
    exit 0
}
if ($req.op -notin 'create','sign' -or $req.name -cnotmatch '\ABaoGate-[a-f0-9]{32}\z') { throw 'Invalid key name' }
$provider = [Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
if ($req.op -eq 'create') {
    $p = [Security.Cryptography.CngKeyCreationParameters]::new()
    $p.Provider = $provider
    $p.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
    $p.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $p.Parameters.Add([Security.Cryptography.CngProperty]::new('Length',[BitConverter]::GetBytes([int]2048),0))
    $k = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa,$req.name,$p)
} else {
    $k = [Security.Cryptography.CngKey]::Open($req.name,$provider)
}
try {
    if ($k.KeyName -cne $req.name -or $k.Provider.Provider -ne $provider.Provider -or
        $k.IsMachineKey -or $k.IsEphemeral -or $k.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None -or
        $k.KeyUsage -ne [Security.Cryptography.CngKeyUsages]::Signing) { throw 'Unexpected key properties' }
    $rsa = [Security.Cryptography.RSACng]::new($k)
    try {
        if ($req.op -eq 'create') {
            $pub = $rsa.ExportParameters($false)
            [Console]::Write([Convert]::ToBase64String($pub.Exponent) + ':' + [Convert]::ToBase64String($pub.Modulus))
        } else {
            $sig = $rsa.SignData($data,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
            [Console]::Write([Convert]::ToBase64String($sig))
        }
    } finally { $rsa.Dispose() }
} finally { $k.Dispose() }
"""


def windows(op, name="", data=b""):
    check(os.name == "nt", "Windows identity requires Windows")
    exe = system_directory() / "WindowsPowerShell/v1.0/powershell.exe"
    proc = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", _WINDOWS],
                          input=json.dumps(dict(op=op, name=name, data=b64(data))).encode("ascii"),
                          capture_output=True, timeout=45)
    check(proc.returncode == 0 and proc.stdout,
          "Unsafe Windows identity ACL" if op.startswith("acl-") else "Windows device key operation failed")
    return proc.stdout.decode("ascii").strip()


def identity(require_tpm=False):
    if os.name == "nt":
        name = "BaoGate-" + secrets.token_hex(16)
        try:
            fields = windows("create", name).split(":")
        except Error:
            if require_tpm:
                raise
            print("TPM key creation failed. Using Windows CurrentUser DPAPI.", file=sys.stderr)
        else:
            e, n = (int.from_bytes(base64.b64decode(v, validate=True), "big") for v in fields)
            check(e == 65537 and n.bit_length() == 2048, "Unexpected TPM RSA key")
            key = public(rsa.RSAPublicNumbers(e, n).public_key())
            return dict(backend="tpm", key=check_key(key, True), handle=name)
    check(not require_tpm, "Windows TPM identity required")
    key = ed25519.Ed25519PrivateKey.generate()
    raw = key.private_bytes(fmt.Encoding.Raw, fmt.PrivateFormat.Raw, fmt.NoEncryption())
    if os.name == "nt":
        return dict(backend="dpapi", key=public(key.public_key()), handle=windows("protect", data=raw))
    return dict(backend="file", key=public(key.public_key()), handle=b64(raw))


def sign(config, message):
    backend, handle = config["backend"], config["handle"]
    if backend == "tpm":
        check(re.fullmatch(r"BaoGate-[a-f0-9]{32}", handle), "Invalid key handle")
        key = fmt.load_ssh_public_key(config["key"].encode("ascii"))
        check(isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048 and key.public_numbers().e == 65537,
              "Invalid TPM identity")
        signature = windows("sign", handle, message)
        key.verify(base64.b64decode(signature, validate=True), message, padding.PKCS1v15(), hashes.SHA256())
        return signature
    check(backend == ("dpapi" if os.name == "nt" else "file"), "Identity storage mismatch")
    secret = windows("unprotect", data=base64.b64decode(handle, validate=True)) if backend == "dpapi" else handle
    key = ed25519.Ed25519PrivateKey.from_private_bytes(base64.b64decode(secret, validate=True))
    check(public(key.public_key()) == config["key"], "Device key mismatch")
    return b64(key.sign(message))


def server_url(url):
    check(isinstance(url, str) and url.isascii() and re.fullmatch(r"https://[^\\?#@\s]+", url),
          "Specify --server https://HOST or BAOGATE_URL")
    u = urlsplit(url)
    check(u.hostname and u.username is None and u.port != 0 and u.path in ("", "/"),
          "Expected an HTTPS origin without a path")
    return url.rstrip("/")


def post(server, path, payload):
    url = urlsplit(server_url(server))
    conn = http.client.HTTPSConnection(url.hostname, url.port, context=ssl.create_default_context(), timeout=20)
    try:
        conn.request("POST", url.path + "/v1/" + path, json.dumps(payload).encode("ascii"),
                     {"Content-Type": "application/json"})
        res = conn.getresponse()
        status = "Gateway HTTP %d" % res.status
        check(200 <= res.status < 300, status + " (request failed, no automatic retry)")
        try:
            raw = res.read(1048577)
            check(len(raw) <= 1048576, status + " (oversized response)")
            data = json.loads(raw)
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            raise Error(status + " (invalid or incomplete JSON response, no automatic retry)") from None
        check(isinstance(data, dict) and "error" not in data, status + " (unexpected response)")
        return data
    finally:
        conn.close()


def request(config, body):
    server, key = config["server"], config["key"]
    nonce = post(server, "challenge", {"key": key})["nonce"]
    sig = sign(config, signing_input(nonce, body))
    return post(server, "device", dict(key=key, nonce=nonce, body=body, signature=sig))


def private_path(create=False):
    folder = (Path(os.environ["LOCALAPPDATA"]) / "BaoGate" if os.name == "nt"
              else Path.home() / ".baogate")
    if sys.platform.startswith("linux") and os.geteuid() == 0:
        import pwd
        check(folder.parent == Path(pwd.getpwuid(0).pw_dir), "Use sudo -H to keep root state in root's home")
    if os.name == "nt":
        check(folder.is_absolute() and folder.drive and not folder.drive.startswith("\\"),
              "Local Windows profile required")
    fresh = not os.path.lexists(folder)
    if fresh:
        check(create, "Run join first")
        folder.mkdir(mode=0o700)
    private_check(folder, True)
    if os.name == "nt":
        check(windows("acl-init" if fresh else "acl-check", str(folder)) == "private",
              "Private Windows profile required")
    return folder / "device.json"


def private_check(path, folder=False):
    meta = path.lstat()
    check((stat.S_ISDIR if folder else stat.S_ISREG)(meta.st_mode) and
          (folder or meta.st_nlink == 1) and not getattr(meta, "st_file_attributes", 0) & 0x400,
          "Unexpected identity link or file type")
    if os.name != "nt":
        check(meta.st_uid == os.geteuid() and not meta.st_mode & 0o077, "Unsafe identity owner or mode")


def exclusive(path, raw, mode=0o600):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode), "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def save(path, config, initial=False):
    raw = json.dumps(config, sort_keys=True).encode("ascii")
    if initial:
        exclusive(path, raw)
        return
    private_check(path)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        file = Path(tmp) / "new"
        exclusive(file, raw)
        os.replace(file, path)


def endpoint(address, port):
    ip = ipaddress.ip_address(address)
    check(str(ip) == address and "%" not in address and not (
        ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local or getattr(ip, "ipv4_mapped", None))
        and type(port) is int and 1 <= port <= 65535, "Invalid target endpoint")
    return address


def host_public_key():
    check(sys.platform.startswith("linux"), "Imported host attachment requires Linux")
    meta = HOST_FILE.lstat()
    check(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022, "Untrusted host key file")
    lines = HOST_FILE.read_bytes().splitlines()
    check(len(lines) == 1, "Expected one SSH host public key")
    return check_key(b" ".join(lines[0].split()[:2]).decode("ascii"))


def local_host_key():
    check(sys.platform.startswith("linux") and os.geteuid() == 0, "Target setup requires local Linux root")
    return host_public_key()


def enrollment_account(user=None):
    """Resolve the account locally. Never select a login from a gateway reply."""
    check(sys.platform.startswith("linux") and os.geteuid() == 0, "Run target enrollment as local Linux root")
    import pwd
    try:
        if user is None:
            sudo, uid = os.environ.get("SUDO_USER"), os.environ.get("SUDO_UID")
            if sudo is not None or uid is not None:
                check(sudo and uid and re.fullmatch(r"[0-9]+", uid)
                      and pwd.getpwuid(int(uid)).pw_name == sudo, "Cannot verify sudo caller")
                user = sudo
            else:
                user = pwd.getpwuid(os.getuid()).pw_name
        check(isinstance(user, str) and re.fullmatch(LOGIN, user), "Invalid local login name")
        entry = pwd.getpwnam(user)
        check(entry.pw_name == user and pwd.getpwuid(entry.pw_uid).pw_name == user
              and (entry.pw_uid == 0) == (user == "root"), "Ambiguous account identity")
    except (KeyError, OverflowError):
        raise Error("Requested account does not exist locally") from None
    home = PurePosixPath(entry.pw_dir)
    check(home.anchor == "/" and home.name and ".." not in home.parts and str(home) == entry.pw_dir
          and entry.pw_dir.isprintable(), "Invalid account home")
    check(entry.pw_shell.startswith("/") and PurePosixPath(entry.pw_shell).name not in ("false", "nologin"),
          "Account has no login shell")
    return dict(user=user, uid=entry.pw_uid, home=str(home))


def ca_pins(config):
    pins = config.get("ca_pins", [])
    check(isinstance(pins, list), "Invalid SSH CA pins")
    if config.get("ca_pin"):  # Backward compatibility with a single saved pin.
        pins = pins + [config["ca_pin"]]
    check(all(re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", pin) for pin in pins), "Invalid CA fingerprint")
    return set(pins)


def trusted_ca(ca, config):
    check_key(ca)
    pins = ca_pins(config)
    return not pins or fingerprint(ca) in pins


def verify_ca(ca, config):
    check(trusted_ca(ca, config), "SSH CA fingerprint mismatch")


def trust_line(config, trust):
    check(re.fullmatch(ID, config["id"]) and trust["user"] == config["join"].get("user", USER) and
          trust["principal"] == "baogate-" + config["id"] and
          trust["ca"] != config["join"].get("host_key"), "Unexpected local SSH account or principal")
    verify_ca(trust["ca"], config)
    return ('restrict,pty,cert-authority,principals="%s" %s\n' %
            (trust["principal"], trust["ca"])).encode("ascii")


def safe_dir(path, create=False):
    created = create and not os.path.lexists(path)
    if created:
        path.mkdir(mode=0o755)
        path.chmod(0o755)
    meta = path.lstat()
    check(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022
          and meta.st_mode & 0o001, "Target path must be root-owned and traversable")
    return created


def root_command(argv, allow_error=False):
    result = subprocess.run(argv, text=True, capture_output=True, timeout=20, stdin=subprocess.DEVNULL,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    check(allow_error or result.returncode == 0, "Could not validate or update " + Path(argv[0]).name)
    return result


def sshd_policy(text, account=None):
    fields = {}
    for line in text.splitlines():
        parts = line.split()
        if parts:
            fields.setdefault(parts[0].lower(), []).extend(parts[1:])
    paths = fields.get("authorizedkeysfile", [])
    check(HOST_FILE.with_suffix("").as_posix() in fields.get("hostkey", []) and
          "ssh-ed25519" in ",".join(fields.get("hostkeyalgorithms", [])).split(",") and
          "ssh-ed25519-cert-v01@openssh.com" in ",".join(fields.get("pubkeyacceptedalgorithms", [])).split(","),
          "Ed25519 host key or SSH user certificates unavailable")
    if account:
        user = account["user"]
        primary = {".ssh/authorized_keys", "%h/.ssh/authorized_keys"}
        check(any(item in primary for item in paths)
              and set(paths) <= primary | {name + "2" for name in primary},
              "Require per-user AuthorizedKeysFile .ssh/authorized_keys or %h/.ssh/authorized_keys")
        check(fields.get("pubkeyauthentication") == ["yes"] and fields.get("strictmodes") == ["yes"]
              and any(m in ("any", "publickey") for m in fields.get("authenticationmethods", []))
              and fields.get("forcecommand", ["none"]) == ["none"]
              and fields.get("chrootdirectory", ["none"]) == ["none"], "Unsupported SSH login policy")
        if user == "root":
            check(fields.get("permitrootlogin") in (["yes"], ["prohibit-password"], ["without-password"]),
                  "sshd does not allow root certificate login")
        check(("allowusers" not in fields or user in fields["allowusers"]) and
              all(re.fullmatch(LOGIN, name) and name != user for name in fields.get("denyusers", [])),
              "SSH user restrictions differ")
        if fields.get("allowgroups") or fields.get("denygroups"):
            groups = root_command(["/usr/bin/id", "-Gn", user]).stdout.split()
            check(groups and (not fields.get("allowgroups") or set(groups).intersection(fields["allowgroups"]))
                  and all(re.fullmatch(LOGIN, name) and name not in groups for name in fields.get("denygroups", [])),
                  "SSH group restrictions differ")
        return
    check(len(paths) == 1 and paths[0] in (".ssh/authorized_keys", "%h/.ssh/authorized_keys",
          str(HOME / ".ssh/authorized_keys")), "Require only AuthorizedKeysFile .ssh/authorized_keys")
    for option in ("trustedusercakeys", "authorizedkeyscommand", "authorizedprincipalscommand",
                   "authorizedprincipalsfile"):
        check(fields.get(option) == ["none"], "External SSH trust is enabled or unknown: " + option)
    check(fields.get("pubkeyauthentication") == ["yes"] and fields.get("strictmodes") == ["yes"]
          and fields.get("hostbasedauthentication") == ["no"]
          and fields.get("gssapiauthentication", ["no"]) == ["no"]
          and fields.get("kerberosauthentication", ["no"]) == ["no"], "Unexpected SSH authentication policy")
    check(fields.get("authenticationmethods") == ["publickey"] or
          (fields.get("authenticationmethods") == ["any"] and
           fields.get("passwordauthentication") == ["no"] and
           fields.get("kbdinteractiveauthentication") == ["no"]), "Require public-key-only SSH")


def check_sshd(enrollment, account=None):
    address = endpoint(enrollment["address"], enrollment["port"])
    root_command(["/usr/sbin/sshd", "-t"])
    # Probe representative Match contexts. This cannot enumerate arbitrary
    # address-dependent rules, so the operator must review such exceptions.
    for peer in ("192.0.2.1", "2001:db8::1"):
        context = "user=%s,host=client.invalid,addr=%s,laddr=%s,lport=%d" % (
            account["user"] if account else USER, peer, address, enrollment["port"])
        sshd_policy(root_command(["/usr/sbin/sshd", "-T", "-C", context]).stdout, account)


def check_restricted_user():
    groups = root_command(["/usr/bin/id", "-Gn", USER]).stdout.split()
    check(groups == [USER], "Unexpected account groups")
    status = root_command(["/usr/bin/passwd", "-S", USER]).stdout.split()
    check(len(status) >= 2 and status[0] == USER and status[1] in ("L", "LK"), "Password lock not confirmed")
    sudo = shutil.which("sudo", path="/usr/bin:/usr/sbin:/bin:/sbin:/usr/local/bin:/usr/local/sbin")
    if sudo:
        result = root_command([sudo, "-n", "-l", "-U", USER], allow_error=True)
        text = (result.stdout + result.stderr).strip()
        check(result.returncode == 1 and re.fullmatch(
              r"User baogate is not allowed to run sudo on [A-Za-z0-9_.-]+\.", text),
              "Could not confirm that sudo is denied")


def managed_account(account, uid):
    return (account and account.pw_uid == uid and uid >= 1000 and
            account.pw_dir == str(HOME) and account.pw_shell == "/bin/sh")


def check_auth(auth, line):
    meta = auth.lstat()
    check(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and meta.st_nlink == 1 and
          not meta.st_mode & 0o022 and meta.st_mode & 0o004 and auth.read_bytes() == line,
          "Unexpected SSH trust file")


def edit_authorized_keys(account, path, edit):
    """Replace one existing regular file through verified directory descriptors."""
    import fcntl
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    home = PurePosixPath(account["home"])
    filename = "authorized_keys"
    with ExitStack() as close:
        parent = os.open("/", flags)
        close.callback(os.close, parent)
        for i, part in enumerate((*home.parts[1:], ".ssh"), 1):
            parent = os.open(part, flags, dir_fd=parent)
            close.callback(os.close, parent)
            info = os.fstat(parent)
            owners = (0, account["uid"]) if i >= len(home.parts) - 1 else (0,)
            check(info.st_uid in owners and not info.st_mode & 0o022, "Unsafe home or .ssh ownership/mode")
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        old = close.enter_context(os.fdopen(fd, "rb"))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        meta = os.fstat(fd)
        check(stat.S_ISREG(meta.st_mode) and meta.st_uid in (0, account["uid"]) and meta.st_nlink == 1
              and not meta.st_mode & 0o7022 and meta.st_size <= 4 * 1024 * 1024,
              "Unsafe or unsupported authorized_keys")
        original = old.read(meta.st_size + 1)
        check(len(original) == meta.st_size and b"\0" not in original, "Invalid authorized_keys")
        replacement = edit(original)
        if replacement == original:
            return
        # The backup stays in the root-only enrollment directory, never in a
        # login user's SSH search path. Preserve existing mode, owner and labels.
        private_check(path.parent, True)
        exclusive(path.parent / ("authorized_keys-" + secrets.token_hex(12) + ".bak"), original)
        temp = ".baogate-" + secrets.token_hex(16)
        new = os.open(temp, os.O_WRONLY | os.O_NOFOLLOW | os.O_EXCL | os.O_CREAT, 0o600, dir_fd=parent)
        staged = close.enter_context(os.fdopen(new, "wb"))
        try:
            staged.write(replacement)
            staged.flush()
            os.fchown(new, meta.st_uid, meta.st_gid)
            os.fchmod(new, stat.S_IMODE(meta.st_mode))
            attrs = lambda f: {k: os.getxattr(f, k) for k in os.listxattr(f)}
            check(attrs(fd) == attrs(new), "Cannot safely preserve authorized_keys ACLs or labels")
            os.fsync(new)
            current = os.stat(filename, dir_fd=parent, follow_symlinks=False)
            check(os.path.samestat(current, meta) and current.st_ctime_ns == meta.st_ctime_ns and
                  os.path.samestat(os.stat(temp, dir_fd=parent, follow_symlinks=False), os.fstat(new)),
                  "Concurrent authorized_keys change")
            os.replace(temp, filename, src_dir_fd=parent, dst_dir_fd=parent)
            temp = None
            os.fsync(parent)
        finally:
            if temp is not None:
                os.unlink(temp, dir_fd=parent)


def existing_target(config, path, trust, line, remove):
    account = config["local_account"]
    check(enrollment_account(config["join"]["user"]) == account, "Enrolled account UID or home changed")
    state = config.get("installed")
    if state:
        check(state.get("kind") == "existing" and state["trust"] == trust and state["uid"] == account["uid"],
              "Existing account trust changed")
    else:
        check(not remove, "No managed trust entry")
    if not remove:
        check_sshd(config["join"], account)
    marker = trust["principal"].encode("ascii")
    entry = line[:-1] + b" " + marker + b"\n"

    def edit(raw):
        rows = raw.splitlines(keepends=True)
        matches = [i for i, item in enumerate(rows) if marker in item]
        if matches:
            check(state and len(matches) == 1 and rows[matches[0]] == entry,
                  "Existing or modified SSH trust entry")
            if not remove:
                return raw
            del rows[matches[0]]
            result = b"".join(rows)
            if state["separator"] and result.endswith(b"\n") and (
                    hashlib.sha256(result[:-1]).hexdigest() == state["before"]):
                return result[:-1]
            return result
        check(not remove and not (state and state.get("ready")), "Managed SSH trust missing")
        check(trust["ca"].split()[1].encode("ascii") not in raw, "CA already present in authorized_keys")
        before = hashlib.sha256(raw).hexdigest()
        check(not state or state["before"] == before, "Account keys changed during enrollment")
        separator = bool(raw and not raw.endswith(b"\n"))
        if not state:
            # Persist the intent before replacement so a retry recognizes only
            # this exact entry, including after interruption during installation.
            config["installed"] = dict(kind="existing", trust=trust, uid=account["uid"], before=before,
                                       separator=separator, ready=False)
            save(path, config)
        return raw + (b"\n" if separator else b"") + entry

    edit_authorized_keys(account, path, edit)
    if remove:
        config["removed"] = True
    else:
        config["installed"]["ready"] = True
    save(path, config)


def ssh_enrolled(config):
    body = config["join"]
    if body["mode"] in ("target", "both"):
        return True  # Includes legacy dedicated-account enrollments.
    return (body["mode"] == "client" and body.get("platform") == "Linux"
            and all(body.get(k) for k in ("address", "port", "host_key", "user"))
            and config.get("local_account", {}).get("user") == body["user"]
            and "attach_host_key" not in body)


def target_account(config, path, trust, remove=False):
    enrollment = config["join"]
    check(ssh_enrolled(config), "No target enrollment")
    if remove:
        check(sys.platform.startswith("linux") and os.geteuid() == 0, "Removal requires local Linux root")
    else:
        check(local_host_key() == enrollment["host_key"], "Local target key changed")
    line = trust_line(config, trust)
    if "user" in enrollment:
        return existing_target(config, path, trust, line, remove)
    check("local_account" not in config and config.get("installed", {}).get("kind") != "existing",
          "Refusing to adopt an existing login as a dedicated account")
    import pwd
    sshdir = HOME / ".ssh"
    auth = sshdir / "authorized_keys"
    safe_dir(HOME.parent.parent)
    try:
        account = pwd.getpwnam(USER)
    except KeyError:
        account = None
    state = config.get("installed")
    if state is None:
        check(not remove and account is None and not os.path.lexists(HOME),
              "Refusing to adopt an existing account or directory")
    else:
        check(managed_account(account, state["uid"]) and state["trust"] == trust,
              "Target account or trust mismatch")
        for folder in (HOME.parent, HOME, sshdir):
            safe_dir(folder)
        if os.path.lexists(auth):
            check_auth(auth, line)
        else:
            check(remove or not state["ready"], "SSH trust was removed locally")
    if remove:
        auth.unlink(missing_ok=True)
        root_command(["/usr/sbin/userdel", USER])
        config["removed"] = True
        save(path, config)
        sshdir.rmdir()
        HOME.rmdir()
        return

    check_sshd(enrollment)
    created_dirs = []
    created_uid = None
    created_file = False
    try:
        if state is None:
            for folder in (HOME.parent, HOME, sshdir):
                if safe_dir(folder, True):
                    created_dirs.append(folder)
                elif folder != HOME.parent:
                    raise Error("Refusing to reuse target directories")
            # Start expired so the account has no login window during checks.
            root_command(["/usr/sbin/useradd", "--no-create-home", "--home-dir", str(HOME),
                          "--user-group", "--shell", "/bin/sh", "--expiredate", "1",
                          "--password", "!", USER])
            account = pwd.getpwnam(USER)
            created_uid = account.pw_uid
            check(managed_account(account, created_uid), "Created user differs from expected identity")
            check_sshd(enrollment)  # Match Group now sees the actual account.
        check_restricted_user()
        if state is None or not state["ready"]:
            if not os.path.lexists(auth):
                exclusive(auth, line, 0o644)
                created_file = True
                auth.chmod(0o644)
            elif state is None:
                raise Error("Refusing to overwrite SSH trust")
            check_auth(auth, line)
            if created_uid is not None:
                root_command(["/usr/sbin/usermod", "--expiredate", "", USER])
                check_restricted_user()
            updated = dict(config, installed={"uid": account.pw_uid, "trust": trust, "ready": True})
            save(path, updated)
            config.update(updated)
    except BaseException:
        # Only undo objects created during this attempt. Never recursively remove
        # a directory, adopt another user or rewrite pre-existing trust.
        if created_file:
            check_auth(auth, line)
            auth.unlink()
        if created_uid is not None:
            check(managed_account(pwd.getpwnam(USER), created_uid), "Rollback stopped: account changed")
            root_command(["/usr/sbin/userdel", USER])
        for folder in reversed(created_dirs):
            folder.rmdir()
        raise
    print("Verified local trust for SSH CA", fingerprint(trust["ca"]))


def validate_status(config, reply):
    check(reply["status"] in ("pending", "installing", "active", "rejected", "revoked")
          and reply.get("role", reply["mode"]) in ROLES
          and re.fullmatch(ID, reply["id"]) and config.get("id", reply["id"]) == reply["id"]
          and reply["fingerprint"] == fingerprint(config["key"]) and
          all(reply[k] == config["join"][k] for k in ("name", "mode")), "Enrollment identity mismatch")
    if "user" in config["join"] and reply.get("user") is not None:
        check(reply["user"] == config["join"]["user"], "Gateway changed the requested account")


def resume(config, path, wait, submit=False, *, with_role=False):
    def outcome(reply):
        if with_role:
            return reply["status"], reply.get("role", reply["mode"])
        return reply["status"]

    if not submit:
        check(config.get("id"), "Enrollment incomplete. Run join to resume")
        result = request(config, {"op": "status"})
        validate_status(config, result)
        return outcome(result)
    deadline = time.monotonic() + wait
    while True:
        result = request(config, config["join"] if submit or not config.get("id") else {"op": "status"})
        submit = False
        validate_status(config, result)
        if "id" not in config:
            config["id"] = result["id"]
            save(path, config)
        if result["status"] == "installing":
            check(not config.get("removed") and ssh_enrolled(config),
                  "Local target installation is not enabled")
            target_account(config, path, result["trust"])
            result = request(config, {"op": "installed"})
            validate_status(config, result)
        if result["status"] not in ("pending", "installing") or time.monotonic() >= deadline:
            return outcome(result)
        time.sleep(min(5, max(0, deadline - time.monotonic())))


def windows_target(row):
    """Only the single SAM login bound to the enrolled Windows SID is valid."""
    platform_name = row.get("platform", "Linux")
    if platform_name == "Linux":
        check("windows_sid" not in row, "Windows SID without Windows target")
        return False
    check(platform_name == "Windows", "Invalid target platform")
    sid = row.get("windows_sid")
    check(isinstance(sid, str) and re.fullmatch(WINDOWS_SID, sid)
          and all(int(n) <= 0xffffffff for n in sid.split("-")[-4:]), "Invalid Windows user SID")
    check(isinstance(row.get("user"), str) and re.fullmatch(WINDOWS_LOGIN, row["user"])
          and "account" not in row and row.get("accounts", []) == []
          and row.get("principal") == "baogate-" + row["id"], "Invalid Windows account binding")
    return True


def targets(config):
    rows = request(config, {"op": "list"})["targets"]
    check(isinstance(rows, list), "Invalid directory")
    ids, names, principals, keys, endpoints = (set() for _ in range(5))
    for row in rows:
        ident, name = row["id"], row["name"]
        check(re.fullmatch(ID, ident) and re.fullmatch(NAME, name) and "account" not in row,
              "Unsafe target identity")
        login_pattern = WINDOWS_LOGIN if windows_target(row) else LOGIN
        host = check_key(row["host_key"])
        addr = endpoint(row["address"], row["port"])
        check(ident not in ids and host not in keys
              and (addr, row["port"]) not in endpoints, "Duplicate target binding")
        ids.add(ident)
        keys.add(host)
        endpoints.add((addr, row["port"]))
        extra = row.get("accounts", [])
        check(isinstance(extra, list), "Invalid account list")
        users = set()
        if row["user"] is None:
            check(row["principal"] is None and row["ca"] is None and extra, "No authorized account")
        for account in ([row] if row["user"] is not None else []) + extra:
            user, principal, ca = (account[k] for k in ("user", "principal", "ca"))
            check(isinstance(user, str) and re.fullmatch(login_pattern, user) and user not in users,
                  "Invalid or duplicate account")
            check(isinstance(principal, str) and principal not in principals and
                  isinstance(ca, str) and check_key(ca) != host, "Invalid account binding")
            if account is not row:
                check("windows_sid" not in account and "platform" not in account, "Invalid account platform")
                check(re.fullmatch(ID, account["id"]) and account["id"] not in ids, "Duplicate account ID")
                ids.add(account["id"])
            if account is not row or user == USER or principal.startswith("baogate-"):
                check(principal == "baogate-" + account["id"], "Invalid managed SSH principal")
            else:
                check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", principal), "Invalid imported SSH principal")
            users.add(user)
            principals.add(principal)
        aliases = row.get("aliases", [])
        check(isinstance(aliases, list), "Invalid target aliases")
        for label in [name] + aliases:
            check(isinstance(label, str) and label and "@" not in label and label.isprintable() and label.strip() == label
                  and label.casefold() not in names, "Ambiguous target name")
            names.add(label.casefold())
    return rows


def select_account(rows, selector):
    user, sep, target = selector.rpartition("@")
    for row in rows:
        if target.casefold() not in [n.casefold() for n in [row["name"]] + row.get("aliases", [])]:
            continue
        login_pattern = WINDOWS_LOGIN if windows_target(row) else LOGIN
        check(not sep or re.fullmatch(login_pattern, user), "Invalid SSH account")
        if not sep or user == row["user"]:
            check(row["user"] is not None, "No default account granted. Specify user@target")
            return row
        for account in row.get("accounts", []):
            if account["user"] == user:
                return dict(row, account=account["id"], user=user, principal=account["principal"], ca=account["ca"])
        raise Error("No grant for that account")
    raise Error("No authorized target with that name")


def verify_cert(row, pubkey, line):
    check(isinstance(line, str) and line.isprintable() and line.startswith("ssh-ed25519-cert-v01@openssh.com "),
          "Invalid SSH certificate encoding")
    cert = fmt.load_ssh_public_identity(line.encode("ascii"))
    check(isinstance(cert, fmt.SSHCertificate), "Expected SSH certificate")
    cert.verify_cert_signature()
    now = int(time.time())
    check(cert.public_bytes().decode("ascii") == line and
          cert.type == fmt.SSHCertificateType.USER and cert.valid_principals == [row["principal"].encode()]
          and public(cert.public_key()) == pubkey and public(cert.signature_key()) == row["ca"]
          and cert.valid_after <= now < cert.valid_before and cert.valid_before - cert.valid_after <= 330
          and cert.valid_before <= now + 315 and not cert.critical_options
          and cert.extensions in ({}, {b"permit-pty": b""}),
          "Certificate principal, key, CA, lifetime or extensions mismatch")


_WINDOWS_DOCTOR = r"""
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$parts = $identity.Name.Split('\')
if ($parts.Count -ne 2 -or $identity.Name -cmatch '[^\x00-\x7f]') { exit 1 }
$login = if ($parts[0] -ieq [Environment]::MachineName) { $parts[1] } else { $identity.Name }
[Console]::WriteLine($login.ToLowerInvariant())
[Console]::WriteLine($identity.User.Value)
"""


def encoded_powershell(script):
    # Only this fixed prefix and Base64 pass through the default SSH shell.
    script = "$ProgressPreference='SilentlyContinue'\n" + script
    text = "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " + b64(script.encode("utf-16le"))
    check(len(text) <= 8000, "Command too long for Windows SSH shell")
    return text


def windows_command(command):
    """Keep argv independent of cmd.exe and PowerShell's native argument rewriting."""
    check(command and command[0] and all("\0" not in arg for arg in command), "Invalid Windows command")

    def literal(value):
        return "'" + b64(value.encode("utf-8")) + "'"

    # Windows PowerShell 5 strips some quotes and empty arguments when invoking
    # native programs. Supply the CRT command line directly, without a shell.
    # Only Base64 literals are substituted; never interpolate command text.
    return encoded_powershell(r"""
$ErrorActionPreference = 'Stop'
function Decode([string]$s) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }
$name = [Management.Automation.WildcardPattern]::Escape((Decode %s))
$c = Get-Command -Name $name -ErrorAction Stop | Select-Object -First 1
if ($c.CommandType -eq 'Alias') { $c = $c.ResolvedCommand }
if ($c.CommandType -eq 'Cmdlet') {
    $a = @(foreach ($s in @(%s)) { Decode $s })
    & $c @a
    exit 0
}
if ($c.CommandType -ne 'Application' -or [IO.Path]::GetExtension($c.Path) -ine '.exe') {
    throw 'Use a native .exe or a PowerShell cmdlet'
}
$info = [Diagnostics.ProcessStartInfo]::new()
$info.UseShellExecute = $false
$info.FileName = $c.Path
$info.Arguments = Decode %s
$p = [Diagnostics.Process]::Start($info)
$p.WaitForExit()
exit $p.ExitCode
""" % (literal(command[0]), ",".join(map(literal, command[1:])), literal(subprocess.list2cmdline(command[1:]))))


def connect(config, row, doctor, command):
    on_windows = windows_target(row)
    remote = []
    if command and not doctor:
        remote = [windows_command(command) if on_windows else shlex.join(command)]
    verify_ca(row["ca"], config)
    private = ed25519.Ed25519PrivateKey.generate()
    pubkey = public(private.public_key())
    body = dict(op="sign", target=row["id"], public_key=pubkey)
    if "account" in row:
        body["account"] = row["account"]
    result = request(config, body)
    line = result["certificate"].strip()
    verify_cert(row, pubkey, line)
    with tempfile.TemporaryDirectory(dir=private_path().parent) as tmp:
        folder = Path(tmp)
        if os.name == "nt" and config.get("backend") in ("tpm", "dpapi"):
            # Windows OpenSSH rejects the OWNER RIGHTS ACE of a Python 0700
            # temp directory. Grant only the current SID before writing keys.
            check(windows("acl-init", str(folder)) == "private", "Unsafe temporary directory")
        key, known = folder / "key", folder / "hosts"
        exclusive(key, private.private_bytes(fmt.Encoding.PEM, fmt.PrivateFormat.OpenSSH, fmt.NoEncryption()))
        exclusive(folder / "key-cert.pub", (line + "\n").encode("ascii"))
        exclusive(known, ("baogate-peer " + row["host_key"] + "\n").encode("ascii"))
        check(not any(c in known.as_posix() for c in '"%\r\n$'), "Unsafe local SSH path")
        options = ["HostKeyAlias=baogate-peer", "HostKeyAlgorithms=ssh-ed25519", "StrictHostKeyChecking=yes",
                   'UserKnownHostsFile="' + known.as_posix() + '"', "GlobalKnownHostsFile=none",
                   "IdentitiesOnly=yes", "IdentityAgent=none", "ControlPath=none", "BatchMode=yes",
                   "PreferredAuthentications=publickey", "PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com",
                   "ForwardAgent=no", "ClearAllForwardings=yes", "UpdateHostKeys=no", "ConnectTimeout=10"]
        cmd = [ssh_executable(), "-F", "none"] + [arg for opt in options for arg in ("-o", opt)]
        cmd.extend(["-p", str(row["port"]), "-i", str(key), "-l", row["user"], row["address"]])
        if doctor and on_windows:
            result = subprocess.run(cmd + [encoded_powershell(_WINDOWS_DOCTOR)], timeout=25,
                                    capture_output=True, text=True, encoding="ascii")
            check(result.returncode == 0 and result.stdout.splitlines() == [row["user"], row["windows_sid"]],
                  "Windows SSH login or SID mismatch")
            print("Verified", row["name"], row["user"], row["windows_sid"], fingerprint(row["host_key"]))
            return 0
        if doctor:
            strict = row["user"] == USER or not row["principal"].startswith("baogate-")
            probe = "id -un && id -u" + (" && id -Gn" if strict else "")
            result = subprocess.run(cmd + [probe], timeout=25, capture_output=True, text=True)
            lines = result.stdout.splitlines()
            check(result.returncode == 0 and len(lines) == (3 if strict else 2)
                  and lines[0] == row["user"] and re.fullmatch(r"[0-9]+", lines[1]), "SSH identity check failed")
            uid = int(lines[1])
            check((uid == 0) == (row["user"] == "root") and
                  (not strict or (uid >= 1000 and lines[2] == row["user"])), "SSH UID or group check failed")
            print("Verified", row["name"], row["user"], fingerprint(row["host_key"]))
            return 0
        return subprocess.call(cmd + remote)


def private_network(value):
    net = ipaddress.ip_network(value)
    check(net.version == 4 and any(net.subnet_of(ipaddress.ip_network(block))
          for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
          "Use a specific private IPv4 network or host")
    return str(net)


def windows_install_plan(config, host, trust, sources):
    # Trust is derived from the local identity and the verified server response.
    # Never pass a private device credential to an installer or a service.
    verify_ca(trust["ca"], config)
    check(re.fullmatch(ID, config["id"]) and host["host_key"] != config["key"]
          and trust["user"] == host["user"] and trust["ca"] not in (host["host_key"], config["key"])
          and trust["principal"] == "baogate-" + config["id"], "Unexpected Windows SSH trust")
    windows_target(dict(host, id=config["id"], platform="Windows", principal=trust["principal"]))
    check(isinstance(sources, list) and 1 <= len(sources) <= 16 and all(isinstance(s, str) for s in sources)
          and type(host["port"]) is int and 1024 <= host["port"] <= 65535, "Invalid Windows listener scope")
    address = str(ipaddress.IPv4Address(host["address"]))
    private_network(address)
    return dict(user=host["user"], sid=host["windows_sid"], port=host["port"], address=address,
                sources=sorted({private_network(s) for s in sources}), principal=trust["principal"],
                ca=trust["ca"], host_key=check_key(host["host_key"]))


def windows_info(address):
    script = r"""
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
$parts=$me.Name.Split('\')
if ($parts.Count -ne 2 -or $me.Name -cmatch '[^\x00-\x7f]') {exit 1}
if ($parts[0] -ieq [Environment]::MachineName) {
    $account=Get-LocalUser -SID $me.User
    if (!$account.Enabled -or $account.Name -ine $parts[1]) {exit 1}
    $login=$account.Name
} else {
    if (!(Get-CimInstance Win32_ComputerSystem).PartOfDomain) {exit 1}
    $login=$me.User.Translate([Security.Principal.NTAccount])
    if ($login.Value -ine $me.Name -or $login.Translate([Security.Principal.SecurityIdentifier]).Value -cne $me.User.Value) {exit 1}
    $login=$login.Value
}
$ip=[Console]::In.ReadToEnd().Trim()
$endpoint=Get-NetIPAddress -AddressFamily IPv4 -IPAddress $ip -ErrorAction Stop
if ($endpoint.AddressState -notcontains 'Preferred') {exit 2}
@{user=$login.ToLowerInvariant();windows_sid=$me.User.Value;service=[bool](Get-Service -Name BaoGateSSH -ErrorAction SilentlyContinue)} | ConvertTo-Json -Compress
"""
    exe = system_directory() / "WindowsPowerShell/v1.0/powershell.exe"
    proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, input=address.encode("ascii"), timeout=30)
    check(proc.returncode == 0, "Use the enrolled local or AD Windows account and an assigned private IPv4 address")
    data = json.loads(proc.stdout)
    check(re.fullmatch(WINDOWS_SID, data["windows_sid"]) and re.fullmatch(WINDOWS_LOGIN, data["user"]),
          "Unsupported Windows account or SID")
    return data


def start_windows_service(plan):
    installer = Path(__file__).resolve().with_name("windows-host.ps1")
    check(installer.is_file() and not installer.is_symlink(), "Install the matching windows-host.ps1 next to the client")
    script = installer.read_text(encoding="utf-8")
    blob = b64(json.dumps(plan, separators=(",", ":")).encode("ascii"))
    # Use system PowerShell and Windows' normal UAC consent prompt. Only the
    # installer and public parameters are elevated, never Python or the client.
    encoded = b64(("& {\n" + script + "\n} -Registration '" + blob + "'\n").encode("utf-16-le"))
    check(len(encoded) < 31000, "Installer too large for Windows")
    exe = system_directory() / "WindowsPowerShell/v1.0/powershell.exe"
    runner = r"""
$ErrorActionPreference='Stop'
$payload=[Console]::In.ReadToEnd()
if ($payload -notmatch '^[a-zA-Z0-9+/]+=*$') {exit 10}
try {
  $p=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand',$payload) -Verb RunAs -WindowStyle Hidden -Wait -PassThru
  exit $p.ExitCode
} catch {exit 11}
"""
    result = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", runner],
                            input=encoded.encode("ascii"), capture_output=True, timeout=275)
    check(result.returncode == 0, "Windows host installation failed at stage %d. Check admin consent, OpenSSH and port. No activation sent." % result.returncode)


def windows_host(args, config, path):
    check(os.name == "nt" and config["join"]["platform"] == "Windows"
          and config["join"]["mode"] == "client" and re.fullmatch(ID, config["id"]),
          "Use an approved Windows client with the original local user")
    check(0 <= args.wait <= 86400 and 1024 <= args.port <= 65535, "Invalid wait or port")
    address = str(ipaddress.IPv4Address(args.address))
    private_network(address)
    sources = sorted({private_network(s) for s in args.allow_from})
    check(1 <= len(sources) <= 16, "Specify the approved private source networks")
    reply = request(config, {"op": "status"})
    validate_status(config, reply)
    check(reply["status"] == "active" and reply.get("role") != "off", "An active, approved device is required")
    info = windows_info(address)
    ssh = system_directory() / "OpenSSH"
    check(all((ssh / name).is_file() for name in ("sshd.exe", "ssh-keygen.exe", "ssh-keyscan.exe")),
          "Install Windows OpenSSH Server and Client first. Leave the normal sshd service unchanged.")
    staged = path.parent / "windows_host_ed25519"
    pubfile = staged.with_suffix(".pub")
    if not os.path.lexists(pubfile):
        check(not info["service"] and not os.path.lexists(staged), "Existing Windows host key or service requires review")
        proc = subprocess.run([ssh / "ssh-keygen.exe", "-q", "-t", "ed25519", "-N", "", "-C", "BaoGateSSH",
                               "-f", staged], capture_output=True, timeout=25, stdin=subprocess.DEVNULL)
        check(proc.returncode == 0, "Cannot generate a dedicated local SSH host key")
    private_check(pubfile)
    public_key = check_key(" ".join(pubfile.read_text(encoding="ascii").split()[:2]))
    check(public_key != config["key"], "Device identity and host key must differ")
    host = dict(address=address, port=args.port, user=info["user"], windows_sid=info["windows_sid"], host_key=public_key)
    print(config["join"]["name"], fingerprint(config["key"]), flush=True)
    print("Windows SSH", host["user"], fingerprint(public_key), flush=True)
    deadline = time.monotonic() + args.wait
    answer = request(config, dict(host, op="host_request"))
    if answer["status"] == "pending":
        print("Verify both fingerprints on the dashboard. Re-run windows-host after approval.", flush=True)
        while time.monotonic() < deadline:
            time.sleep(min(5, max(0, deadline-time.monotonic())))
            # Poll status without resubmitting an application rejected by the owner.
            state = request(config, {"op": "host_status"})
            if state["status"] == "pending":
                continue
            check(state["status"] == "installing", "No approved host request")
            answer = request(config, dict(host, op="host_request"))
            break
        if answer["status"] == "pending":
            return 2
    check(answer["status"] in ("installing", "active"), "Missing host approval")
    plan = windows_install_plan(config, host, answer["trust"], sources)
    manifest = path.parent / "windows-host.json"
    if os.path.lexists(manifest):
        private_check(manifest)
        check(json.loads(manifest.read_bytes()) == plan, "Local listener parameters changed")
    else:
        check(not info["service"] and answer["status"] == "installing", "Cannot adopt an existing SSH service")
        save(manifest, plan, initial=True)
    if not info["service"]:
        check(answer["status"] == "installing", "Previously installed Windows SSH service is missing")
        private_check(staged)
        start_windows_service(plan)
    proc = subprocess.run([ssh / "ssh-keyscan.exe", "-4", "-T", "6", "-p", str(args.port),
                           "-t", "ed25519", address], capture_output=True, timeout=18, stdin=subprocess.DEVNULL)
    check(proc.returncode == 0 and any(" ".join(line.split()[1:3]) == public_key
          for line in proc.stdout.decode("ascii").splitlines()), "Listener host key not verified. No activation sent.")
    if answer["status"] == "installing":
        result = request(config, dict(host, op="host_installed"))
        check(result["status"] == "active", "Windows installation was not confirmed")
    if os.path.lexists(staged):
        private_check(staged)
        staged.unlink()
    print("Windows SSH registered. Current mode and grants preserved.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="BaoGate device enrollment and SSH", allow_abbrev=False)
    parser.add_argument("--server", default=os.environ.get("BAOGATE_URL"))
    parser.add_argument("--trusted-ca", action="append", help="Additional per-run CA fingerprint restriction")
    sub = parser.add_subparsers(dest="action", required=True)
    enroll = sub.add_parser("join", aliases=["init"])
    enroll.add_argument("--mode", choices=["client", "target", "both"],
                        help="Initial role (default: target with --address, otherwise client)")
    enroll.add_argument("--name")
    enroll.add_argument("--user", help="Existing Linux login for a new target (default: sudo caller or local user)")
    enroll.add_argument("--attach", metavar="HOSTNAME", help="Apply as a client on an imported Linux target")
    enroll.add_argument("--address", help="Register Linux SSH capability too, using this reachable IP")
    enroll.add_argument("--port", type=int)
    enroll.add_argument("--wait", type=int, default=300, metavar="SECONDS")
    enroll.add_argument("--require-tpm", action="store_true")
    enroll.add_argument("--ca-fingerprint", action="append", help="Repeat for each trusted SSH CA")
    sub.add_parser("status")
    sub.add_parser("list")
    sub.add_parser("remove-target")
    receiver = sub.add_parser("windows-host", help="Register SSH on an already approved Windows client")
    receiver.add_argument("--address", required=True, help="Local private IPv4 address reachable by peers")
    receiver.add_argument("--port", type=int, default=22222)
    receiver.add_argument("--allow-from", required=True, action="append", help="Private IPv4 source CIDR, repeat as needed")
    receiver.add_argument("--wait", type=int, default=300, metavar="SECONDS")
    sub.add_parser("doctor").add_argument("target")
    go = sub.add_parser("go")
    go.add_argument("target")
    go.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    trusted = ca_pins({"ca_pins": args.trusted_ca or []})
    joining = args.action in ("join", "init")
    path = private_path(create=joining)
    if joining:
        check(0 <= args.wait <= 86400, "Wait must be 0 to 86400 seconds")
        if args.attach is not None:
            check(re.fullmatch(NAME, args.attach) and args.name in (None, args.attach)
                  and args.mode in (None, "client") and args.address is None and args.port is None,
                  "Use --attach with the imported hostname and client mode only")
    if os.path.lexists(path):
        private_check(path)
        config = json.loads(path.read_bytes())
        if args.server and args.action != "remove-target":
            check(server_url(args.server) == config["server"], "Device is bound to another server")
        if joining:
            saved = config["join"]
            check(args.address is None or ssh_enrolled(config),
                  "Cannot add SSH to this existing identity in place. Keep its original enrollment.")
            if args.attach is not None:
                check(saved.get("attach_host_key") and args.attach == saved["name"],
                      "Cannot attach an existing identity to another enrollment")
            if "attach_host_key" in saved:
                check(saved["mode"] == "client" and host_public_key() == saved["attach_host_key"],
                      "Local SSH host public key changed")
            for field in ("mode", "name", "address", "port", "user"):
                value = getattr(args, field)
                check(value is None or value == config["join"].get(field), "Device settings cannot be overwritten")
            check(not args.ca_fingerprint or set(args.ca_fingerprint) == ca_pins(config), "CA pins changed")
            check(not args.require_tpm or config["backend"] == "tpm", "Existing identity does not use TPM")
    else:
        check(joining, "Run join first")
        url = server_url(args.server)
        name = args.attach or args.name or socket.gethostname().split(".")[0].lower()
        check(re.fullmatch(NAME, name), "Use --name with a short lowercase hostname")
        mode = args.mode or ("target" if args.address is not None else "client")
        body = dict(op="join", name=name, mode=mode, platform=platform.system())
        account = None
        check(args.user is None or args.address is not None, "--user requires a Linux SSH address")
        if args.attach is not None:
            body["attach_host_key"] = host_public_key()
        elif args.address is not None or mode in ("target", "both"):
            check(body["platform"] == "Linux", "Only Linux supports SSH host enrollment")
            check(args.address, "Supply --address for Linux targets")
            port = args.port if args.port is not None else 22
            account = enrollment_account(args.user)
            body.update(address=endpoint(args.address, port), port=port, host_key=local_host_key(),
                        user=account["user"])
        else:
            check(args.address is None and args.port is None, "Client enrollment has no target address")
        pins = sorted(ca_pins({"ca_pins": args.ca_fingerprint or []}))
        check(not trusted or not pins or set(pins) <= trusted, "Requested CA outside site policy")
        if trusted and not pins:
            pins = sorted(trusted)
        config = dict(server=url, join=body, ca_pins=pins, **identity(args.require_tpm))
        if account:
            config["local_account"] = account
        save(path, config, initial=True)
    if args.action == "remove-target":
        check(config.get("installed") and not config.get("removed"), "No locally installed target")
        target_account(config, path, config["installed"]["trust"], remove=True)
        print("Removed managed SSH trust. Revoke the device on the server separately.")
        return 0
    if trusted:
        pinned = ca_pins(config)
        check(not pinned or pinned <= trusted, "Saved CA outside site policy")
        if not pinned:
            config["ca_pins"] = sorted(trusted)
    check(not config.get("removed"), "Local target removed. Revoke the device on the server.")
    if args.action == "windows-host":
        return windows_host(args, config, path)
    if joining or args.action == "status":
        print(config["join"]["name"], config["backend"], fingerprint(config["key"]), flush=True)
        host_key = config["join"].get("host_key") or config["join"].get("attach_host_key")
        if host_key:
            print("SSH host", fingerprint(host_key), flush=True)
        if "user" in config["join"]:
            print("SSH account", config["join"]["user"], flush=True)
            if joining and config["join"]["mode"] == "client":
                print("Full registration installs SSH trust after approval. Initial role: client.", flush=True)
        elif (joining and config["join"].get("platform") == "Linux"
              and not host_key and not ssh_enrolled(config)):
            print("Client only. No SSH access will be installed. For a new Linux enrollment with SSH, use\n"
                  "sudo -H python3 client/baogate.py --server https://GATEWAY join --address HOST_IP\n"
                  "Requires a trusted root console, reachable SSH host and existing account with authorized_keys.\n"
                  "Existing identities cannot be upgraded by changing OS users.", flush=True)
        if joining and args.wait:
            print("Waiting for device approval. Run join again to resume.", flush=True)
    state, role = resume(config, path, args.wait if joining else 0, submit=joining, with_role=True)
    if joining or args.action == "status":
        print(state)
        print("Role", role, "-", ROLES[role] if state == "active" else "awaiting activation or unavailable")
        if state == "active" and "attach_host_key" in config["join"] and role in ("target", "off"):
            print("Attachment keeps the existing role. Outbound signing requires client or both and a target grant.")
        if state == "installing":
            print("Run join from the local Linux root console to install trust.")
        return 0 if state == "active" or args.action == "status" else 2
    check(state == "active" and role in ("client", "both"),
          "Device cannot initiate connections (state %s, role %s)" % (state, role))
    rows = targets(config)
    if args.action == "list":
        for row in rows:
            print(row["name"], *row.get("aliases", []), fingerprint(row["host_key"]))
            for account in ([row] if row["user"] is not None else []) + row.get("accounts", []):
                print(" ", account["user"] + "@" + row["name"], "(default)" if account is row else "(explicit)",
                      "CA" if trusted_ca(account["ca"], config) else "UNTRUSTED CA", fingerprint(account["ca"]))
        return 0
    return connect(config, select_account(rows, args.target), args.action == "doctor", getattr(args, "command", []))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Error as exc:
        print("BaoGate:", exc, file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, InvalidSignature, UnsupportedAlgorithm,
            subprocess.SubprocessError,
            http.client.HTTPException) as exc:
        print("BaoGate: operation failed (%s). Check network, trust and local state." % type(exc).__name__,
              file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
