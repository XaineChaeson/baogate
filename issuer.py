"""OpenBao SSH signing adapter. The broker never handles an owner credential."""
from __future__ import annotations

import base64
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import tempfile
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa


AUTH = "baogate"
MOUNT = "baogate-ssh"
POLICY = "baogate-issuer"
ROLE = "broker"
ISSUER = "baogate"
AUDIENCE = "baogate-openbao"
SUBJECT = "baogate-issuer"
TTL = 180
NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}"
DEVICE = r"baogate-[0-9a-f]{32}"


class Error(RuntimeError):
    """Errors contain static descriptions only."""


class HTTPError(Error):
    def __init__(self, code, path=""):
        self.code = code
        # Only fixed labels are printable. User names and imported routes stay private.
        labels = {"auth/userpass/login/": "owner login", "auth/token/revoke-self": "session revocation",
                  "sys/mounts": "mounts", "sys/auth": "auth mounts", "sys/policies/": "policy",
                  "auth/" + AUTH + "/login": "broker login", "auth/" + AUTH + "/config": "JWT keys",
                  "auth/" + AUTH + "/role": "JWT role", MOUNT + "/config/ca": "SSH CA",
                  MOUNT + "/issuers": "SSH issuers", MOUNT + "/roles": "SSH role",
                  MOUNT + "/sign/": "SSH signing"}
        stage = next((label for prefix, label in labels.items() if path.startswith(prefix)), "registry or legacy")
        super().__init__(f"OpenBao HTTP {code} ({stage})")


class NoIssuer(HTTPError):
    """The dedicated SSH engine positively reports no configured default."""


def require(ok, reason):
    if not ok:
        raise Error(reason)


class Client:
    """Direct requests only. Do not use proxies, follow redirects or log responses."""
    def __init__(self, addr: str, token: str | None = None):
        require(isinstance(addr, str) and addr.isascii() and not re.search(r"[\s\\?#@]", addr),
                "Invalid OpenBao address")
        url = urlsplit(addr)
        self.internal = addr.rstrip("/") == "http://openbao:8200"
        require((url.scheme == "https" or self.internal) and url.hostname and
                url.path in ("", "/") and not url.username and not url.password, "HTTPS required")
        self.host, self.port = url.hostname, url.port
        self.token = token

    def call(self, path, body=None, *, method=None, missing=False):
        require(re.fullmatch(r"[a-zA-Z0-9_./-]+", path) and
                not {"", ".", ".."}.intersection(path.split("/")), "Invalid API path")
        headers = {"Content-Type": "application/json", "X-Vault-Request": "true"}
        if self.token:
            headers["X-Vault-Token"] = self.token
        try:
            if self.internal:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=8)
            else:
                conn = http.client.HTTPSConnection(self.host, self.port, timeout=8,
                                                    context=ssl.create_default_context())
            try:
                payload = None if body is None else json.dumps(body).encode()
                # GET with list=true also works behind proxies without the LIST verb.
                route = "/v1/" + path
                if method == "LIST":
                    route += "?list=true"
                    method = "GET"
                conn.request(method or ("GET" if body is None else "POST"), route, payload, headers)
                response = conn.getresponse()
                if missing and response.status == 404:
                    return None
                if response.status == 400 and path == MOUNT + "/config/ca" and payload is None:
                    errors = json.loads(response.read(4096)).get("errors")
                    if errors == ["no default issuer currently configured"]:
                        raise NoIssuer(400, path)
                if response.status not in (200, 204):
                    raise HTTPError(response.status, path)
                data = response.read(2**21 + 1)
                require(len(data) <= 2**21, "OpenBao response too large")
                return json.loads(data) if data else {}
            finally:
                conn.close()
        except (OSError, ValueError, http.client.HTTPException):
            raise Error("OpenBao connection or response failed") from None

    def revoke(self):
        if self.token:
            try:
                self.call("auth/token/revoke-self", {})
            finally:
                self.token = None


def _create(path: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    raw = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    fd, tmp = tempfile.mkstemp(prefix=".issuer-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            if os.name == "posix":
                os.fchmod(out.fileno(), 0o600)
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        try:
            # Atomic publication without replacing a concurrent creator's key.
            os.link(tmp, path)
        except FileExistsError:
            pass
    finally:
        os.unlink(tmp)


def _key():
    folder = Path(os.environ.get("BAOGATE_DATA", "/data"))
    require(folder.is_absolute(), "The issuer data path must be absolute")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and
            (os.name != "posix" or (info.st_uid == os.getuid() and not info.st_mode & 0o022)),
            "Unsafe issuer directory")
    path = folder / "issuer.pem"
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        path.lstat()
    except FileNotFoundError:
        _create(path)
    require(stat.S_ISREG(path.lstat().st_mode), "Unsafe issuer file")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= 8192 and
                (os.name != "posix" or (info.st_uid == os.getuid() and
                                        stat.S_IMODE(info.st_mode) == 0o600)), "Unsafe issuer file")
        raw = stream.read(8193)
    try:
        key = ser.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError):
        raise Error("Invalid issuer key") from None
    require(isinstance(key, rsa.RSAPrivateKey) and key.key_size == 3072 and
            key.public_key().public_numbers().e == 65537, "Wrong issuer key type")
    return key


def public_key() -> str:
    return _key().public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()


def _jwt() -> str:
    def encode(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    now = int(time.time())
    claims = dict(iss=ISSUER, aud=AUDIENCE, sub=SUBJECT, iat=now, nbf=now - 5,
                  exp=now + 45, jti=secrets.token_hex(16))
    body = encode(b'{"alg":"RS256","typ":"JWT"}') + b"." + encode(json.dumps(claims).encode())
    signature = _key().sign(body, padding.PKCS1v15(), hashes.SHA256())
    return (body + b"." + encode(signature)).decode()


@contextmanager
def _session():
    client = Client(os.environ.get("BAO_ADDR", ""))
    auth = client.call("auth/" + AUTH + "/login", {"role": ROLE, "jwt": _jwt()})["auth"]
    client.token = auth["client_token"]
    try:
        require(client.token and auth["policies"] == [POLICY] and not auth.get("identity_policies")
                and 0 < auth["lease_duration"] <= TTL, "Unexpected broker privileges or lifetime")
        yield client
    finally:
        client.revoke()


def ready() -> bool:
    try:
        with _session():
            pass
        return True
    except Exception:
        return False


def ed_key(text: str) -> str:
    require(isinstance(text, str) and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", text),
            "Expected an Ed25519 public key")
    try:
        key = ser.load_ssh_public_key(text.encode())
        require(isinstance(key, ed25519.Ed25519PublicKey), "Invalid key")
        return key.public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()
    except (ValueError, TypeError):
        raise Error("Invalid Ed25519 public key") from None


def sign(principal: str, public_key: str, legacy: bool) -> str:
    require(type(legacy) is bool and isinstance(principal, str) and
            re.fullmatch(NAME if legacy else DEVICE, principal), "Invalid SSH principal")
    if legacy:
        mount = os.environ.get("BAOGATE_LEGACY_MOUNT", "")
        require(re.fullmatch(NAME, mount) and mount != MOUNT, "Invalid legacy mount")
        role = principal
    else:
        mount, role = MOUNT, "device"
    key = ed_key(public_key)
    with _session() as client:
        response = client.call(f"{mount}/sign/{role}", {
            "public_key": key, "valid_principals": principal, "cert_type": "user", "ttl": "5m"})
    try:
        signed = response["data"]["signed_key"].strip()
        cert = ser.load_ssh_public_identity(signed.encode("ascii"))
        now = int(time.time())
        require(isinstance(cert, ser.SSHCertificate) and cert.type == ser.SSHCertificateType.USER and
                cert.valid_principals == [principal.encode()] and not cert.critical_options and
                set(cert.extensions) <= {b"permit-pty"} and cert.valid_after <= now + 5 and
                now < cert.valid_before <= now + 315 and cert.valid_before - cert.valid_after <= 330 and
                cert.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH) == key.encode(),
                "Unexpected certificate scope")
        cert.verify_cert_signature()
        return cert.public_bytes().decode()
    except Exception:
        raise Error("Invalid SSH certificate response") from None
