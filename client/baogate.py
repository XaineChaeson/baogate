#!/usr/bin/env python3
"""BaoGate device client. Python 3.9+, cryptography >= 41, OpenSSH >= 8.5."""
import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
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
        raw = res.read(1048577)
        check(len(raw) <= 1048576, "Oversized server response")
        data = json.loads(raw)
        check(isinstance(data, dict), "Unexpected response")
        if not 200 <= res.status < 300 or "error" in data:
            raise Error("Server HTTP %d: %s" % (res.status, ascii(str(data.get("error", ""))[:200])))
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
    check(re.fullmatch(ID, config["id"]) and trust["user"] == USER and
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


def sshd_policy(text):
    fields = {}
    for line in text.splitlines():
        parts = line.split()
        if parts:
            fields.setdefault(parts[0].lower(), []).extend(parts[1:])
    paths = fields.get("authorizedkeysfile", [])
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
    check(HOST_FILE.with_suffix("").as_posix() in fields.get("hostkey", []) and
          "ssh-ed25519" in ",".join(fields.get("hostkeyalgorithms", [])).split(",") and
          "ssh-ed25519-cert-v01@openssh.com" in ",".join(fields.get("pubkeyacceptedalgorithms", [])).split(","),
          "Ed25519 host key or SSH user certificates unavailable")


def check_sshd(enrollment):
    address = endpoint(enrollment["address"], enrollment["port"])
    root_command(["/usr/sbin/sshd", "-t"])
    # Probe representative Match contexts. This cannot enumerate arbitrary
    # address-dependent rules, so the operator must review such exceptions.
    for peer in ("192.0.2.1", "2001:db8::1"):
        context = "user=%s,host=client.invalid,addr=%s,laddr=%s,lport=%d" % (
            USER, peer, address, enrollment["port"])
        sshd_policy(root_command(["/usr/sbin/sshd", "-T", "-C", context]).stdout)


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


def target_account(config, path, trust, remove=False):
    enrollment = config["join"]
    check(enrollment["mode"] in ("target", "both"), "No target enrollment")
    if remove:
        check(sys.platform.startswith("linux") and os.geteuid() == 0, "Removal requires local Linux root")
    else:
        check(local_host_key() == enrollment["host_key"], "Local target key changed")
    line = trust_line(config, trust)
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
            check(not config.get("removed") and config["join"]["mode"] in ("target", "both"),
                  "Local target installation is not enabled")
            target_account(config, path, result["trust"])
            result = request(config, {"op": "installed"})
            validate_status(config, result)
        if result["status"] not in ("pending", "installing") or time.monotonic() >= deadline:
            return outcome(result)
        time.sleep(min(5, max(0, deadline - time.monotonic())))


def targets(config):
    rows = request(config, {"op": "list"})["targets"]
    check(isinstance(rows, list), "Invalid directory")
    ids, names, principals, keys, endpoints = (set() for _ in range(5))
    for row in rows:
        ident, name, principal, user = (row[k] for k in ("id", "name", "principal", "user"))
        check(re.fullmatch(ID, ident) and re.fullmatch(NAME, name) and
              re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) and user != "root", "Unsafe target identity")
        if user == USER or principal.startswith("baogate-"):
            check(user == USER and principal == "baogate-" + ident, "Invalid managed SSH principal")
        else:
            check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", principal), "Invalid imported SSH principal")
        check_key(row["ca"])
        host = check_key(row["host_key"])
        addr = endpoint(row["address"], row["port"])
        check(ident not in ids and principal not in principals and host not in keys and host != row["ca"]
              and (addr, row["port"]) not in endpoints, "Duplicate target binding")
        ids.add(ident)
        keys.add(host)
        principals.add(principal)
        endpoints.add((addr, row["port"]))
        aliases = row.get("aliases", [])
        check(isinstance(aliases, list), "Invalid target aliases")
        for label in [name] + aliases:
            check(isinstance(label, str) and label and label.isprintable() and label.strip() == label
                  and label.casefold() not in names, "Ambiguous target name")
            names.add(label.casefold())
    return rows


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


def connect(config, row, doctor, command):
    verify_ca(row["ca"], config)
    private = ed25519.Ed25519PrivateKey.generate()
    pubkey = public(private.public_key())
    result = request(config, dict(op="sign", target=row["id"], public_key=pubkey))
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
        if doctor:
            result = subprocess.run(cmd + ["id -un && id -u && id -Gn"], timeout=25, capture_output=True, text=True)
            lines = result.stdout.splitlines()
            check(result.returncode == 0 and len(lines) == 3 and lines[0] == lines[2] == row["user"]
                  and int(lines[1]) >= 1000, "SSH identity or group check failed")
            print("Verified", row["name"], row["user"], fingerprint(row["host_key"]))
            return 0
        return subprocess.call(cmd + ([shlex.join(command)] if command else []))


def main(argv=None):
    parser = argparse.ArgumentParser(description="BaoGate device enrollment and SSH", allow_abbrev=False)
    parser.add_argument("--server", default=os.environ.get("BAOGATE_URL"))
    parser.add_argument("--trusted-ca", action="append", help="Additional per-run CA fingerprint restriction")
    sub = parser.add_subparsers(dest="action", required=True)
    enroll = sub.add_parser("join", aliases=["init"])
    enroll.add_argument("--mode", choices=["client", "target", "both"])
    enroll.add_argument("--name")
    enroll.add_argument("--attach", metavar="HOSTNAME", help="Apply as a client on an imported Linux target")
    enroll.add_argument("--address")
    enroll.add_argument("--port", type=int)
    enroll.add_argument("--wait", type=int, default=300, metavar="SECONDS")
    enroll.add_argument("--require-tpm", action="store_true")
    enroll.add_argument("--ca-fingerprint", action="append", help="Repeat for each trusted SSH CA")
    sub.add_parser("status")
    sub.add_parser("list")
    sub.add_parser("remove-target")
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
            if args.attach is not None:
                check(saved.get("attach_host_key") and args.attach == saved["name"],
                      "Cannot attach an existing identity to another enrollment")
            if "attach_host_key" in saved:
                check(saved["mode"] == "client" and host_public_key() == saved["attach_host_key"],
                      "Local SSH host public key changed")
            for field in ("mode", "name", "address", "port"):
                value = getattr(args, field)
                check(value is None or value == config["join"].get(field), "Device settings cannot be overwritten")
            check(not args.ca_fingerprint or set(args.ca_fingerprint) == ca_pins(config), "CA pins changed")
            check(not args.require_tpm or config["backend"] == "tpm", "Existing identity does not use TPM")
    else:
        check(joining, "Run join first")
        url = server_url(args.server)
        name = args.attach or args.name or socket.gethostname().split(".")[0].lower()
        check(re.fullmatch(NAME, name), "Use --name with a short lowercase hostname")
        mode = args.mode or "client"
        body = dict(op="join", name=name, mode=mode, platform=platform.system())
        if args.attach is not None:
            body["attach_host_key"] = host_public_key()
        elif mode in ("target", "both"):
            check(args.address, "Supply --address for Linux targets")
            port = args.port if args.port is not None else 22
            body.update(address=endpoint(args.address, port), port=port, host_key=local_host_key())
        else:
            check(args.address is None and args.port is None, "Client enrollment has no target address")
        pins = sorted(ca_pins({"ca_pins": args.ca_fingerprint or []}))
        check(not trusted or not pins or set(pins) <= trusted, "Requested CA outside site policy")
        if trusted and not pins:
            pins = sorted(trusted)
        config = dict(server=url, join=body, ca_pins=pins, **identity(args.require_tpm))
        save(path, config, initial=True)
    if args.action == "remove-target":
        check(config.get("installed") and not config.get("removed"), "No locally installed target")
        target_account(config, path, config["installed"]["trust"], remove=True)
        print("Removed local SSH trust and account. Revoke the device on the server separately.")
        return 0
    if trusted:
        pinned = ca_pins(config)
        check(not pinned or pinned <= trusted, "Saved CA outside site policy")
        if not pinned:
            config["ca_pins"] = sorted(trusted)
    check(not config.get("removed"), "Local target removed. Revoke the device on the server.")
    if joining or args.action == "status":
        print(config["join"]["name"], config["backend"], fingerprint(config["key"]), flush=True)
        host_key = config["join"].get("host_key") or config["join"].get("attach_host_key")
        if host_key:
            print("SSH host", fingerprint(host_key), flush=True)
        if joining and args.wait:
            print("Waiting for device approval. Run join again to resume.", flush=True)
    state, role = resume(config, path, args.wait if joining else 0, submit=joining, with_role=True)
    if joining or args.action == "status":
        print(state)
        print("Role", role, "-", ROLES[role] if state == "active" else "awaiting activation or unavailable")
        if state == "installing":
            print("Run join from the local Linux root console to install trust.")
        return 0 if state == "active" or args.action == "status" else 2
    check(state == "active" and role in ("client", "both"),
          "Device cannot initiate connections (state %s, role %s)" % (state, role))
    rows = targets(config)
    if args.action == "list":
        for row in rows:
            print(row["name"], *row.get("aliases", []), fingerprint(row["host_key"]),
                  "CA" if trusted_ca(row["ca"], config) else "UNTRUSTED CA", fingerprint(row["ca"]))
        return 0
    for row in rows:
        if args.target.casefold() in [name.casefold() for name in [row["name"]] + row.get("aliases", [])]:
            return connect(config, row, args.action == "doctor", getattr(args, "command", []))
    raise Error("No authorized target with that name")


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
