"""Generate and operate one Linux Compose site. See docs/standalone.md."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DNS = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
FQDN = rf"(?:{DNS}\.)+[a-z][a-z0-9-]{{0,61}}[a-z0-9]"
LOCAL = "https://openbao:8200"
OIDC_PIN = "org.baogate.oidc-sha256"
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def plan(args):
    net = ipaddress.IPv4Network(args.network)
    require(net.prefixlen == 28 and any(net.subnet_of(r) for r in PRIVATE),
            "Choose an unused RFC 1918 IPv4 /28")
    proxy, broker, bao, installer = (str(net[i]) for i in range(2, 6))
    require(re.fullmatch(FQDN, args.domain) and len(args.domain) <= 253, "Use a lowercase DNS name")
    bind = ipaddress.IPv4Address(args.bind)
    require(not (bind.is_unspecified or bind.is_multicast or bind.is_reserved or bind in net),
            "Use a specific interface")
    allow = [ipaddress.IPv4Network(value) for value in args.allow]
    require(all(n.prefixlen >= 8 and not n.overlaps(net) for n in allow), "Check allowed client ranges")
    remote = bool(args.bao_url)
    if remote:
        endpoint = re.fullmatch(rf"https://{FQDN}(?::([1-9][0-9]{{0,4}}))?", args.bao_url)
        require(endpoint and int(endpoint[1] or "443") <= 65535
                and args.source, "Use an HTTPS OpenBao origin and --source IPv4/32")
        single = ipaddress.IPv4Network(args.source)
        require(single.prefixlen == 32 and not single.network_address.is_unspecified, "Expected IPv4 /32")
        source = str(single)
    else:
        require(not args.source and not args.bao_ca, "External OpenBao options require --bao-url")
        source = broker + "/32"

    def service(image, user, volumes, networks):
        return dict(image=image, user=user, read_only=True, cap_drop=["ALL"],
                    security_opt=["no-new-privileges:true"], restart="unless-stopped",
                    tmpfs=["/tmp:rw,noexec,nosuid,nodev,mode=1777,size=64m"],
                    volumes=volumes, networks=networks)

    image = "local/baogate:" + project(args.site)
    env = {"BAO_ADDR": args.bao_url or LOCAL}
    trust = []
    if not remote or args.bao_ca:
        env["SSL_CERT_FILE"] = "/trust.pem"
        trust = ["./trust.pem:/trust.pem:ro"]
    app_net = {"private": {"ipv4_address": broker}}
    tools_net = {"private": {"ipv4_address": installer}}
    if remote:
        app_net["egress"] = {}
        tools_net = {"egress": {}}
    app = service(image, "18321:18321", ["./data:/data", "./config:/config:ro"] + trust, app_net)
    app["environment"] = dict(env, BAOGATE_PROXY=proxy, BAOGATE_ORIGIN="https://" + args.domain,
                              BAOGATE_LOGIN="passkey")
    # Key creation must work without the broker's fixed IP or access to any service.
    keygen = service(image, "18321:18321", ["./data:/data"], {})
    del keygen["networks"]
    keygen.update(network_mode="none", profiles=["tools"], restart="no", healthcheck={"disable": True},
                  command=["python", "-c", "from issuer import public_key; print(public_key(),end='')"])
    tools = service(image, "18321:18321", ["./exchange:/exchange", "./provision.py:/app/provision.py:ro",
                                          "./issuer.pub:/issuer.pub:ro"] + trust, tools_net)
    tools.update(environment=env, profiles=["tools"], restart="no", healthcheck={"disable": True},
                 command=["python", "/app/provision.py", "--url", env["BAO_ADDR"],
                          "--source", source, "--public-key", "/issuer.pub", "--out", "/exchange/seed.json"])
    gateway = service("nginx:1.30-alpine", "101:101", ["./tls:/tls:ro", "./nginx.conf:/etc/nginx/nginx.conf:ro"],
                      {"private": {"ipv4_address": proxy}, "edge": {}})
    gateway.update(ports=[f"{bind}:443:8443"], entrypoint=["nginx"], command=["-g", "daemon off;"],
                   depends_on={"app": {"condition": "service_healthy"}})
    for local in (app, keygen, tools):
        local["pull_policy"] = "never"
    services = {"app": app, "gateway": gateway, "installer": tools, "keygen": keygen}
    pool = {"subnet": str(net), "gateway": str(net[1])}
    networks = {"edge": {}, "private": {"internal": True, "ipam": {"config": [pool]}}}
    if remote:
        networks["egress"] = {}
    else:
        server = service("ghcr.io/openbao/openbao:2.7.3", "100:1000",
                         ["./raft:/data", "./bao:/etc/bao:ro"], {"private": {"ipv4_address": bao}})
        server.update(entrypoint=["bao"], command=["server", "-config=/etc/bao/server.hcl"],
                      environment={"BAO_ADDR": LOCAL, "BAO_CACERT": "/etc/bao/server.crt", "HOME": "/tmp"})
        services["openbao"] = server

    conf = (HERE / "nginx.conf.in").read_text()
    conf = conf.replace("@DOMAIN@", args.domain).replace("@APP@", broker)
    conf = conf.replace("@ALLOW@", "\n    ".join(f"allow {cidr};" for cidr in allow))
    return {"services": services, "networks": networks}, conf


def project(site):
    return "bg-" + hashlib.sha256(str(site).encode()).hexdigest()[:12]


def save(path, data, gid=18321):
    with path.open("xb") as file:
        file.write(data)
    os.chown(path, 0, gid)
    path.chmod(0o440)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate configuration field")
    return obj


def oidc_bytes(services, document):
    env = services["app"]["environment"]
    require("openbao" not in services and isinstance(document, dict) and
            set(document) == {"url", "provider", "client_id", "subject"} and
            all(type(value) is str for value in document.values()),
            "Expected four public OIDC fields for an existing HTTPS OpenBao")
    url = document["url"]
    endpoint = re.fullmatch(rf"https://{FQDN}(?::([1-9][0-9]{{0,4}}))?", url)
    require(endpoint and int(endpoint[1] or "443") <= 65535 and url == env["BAO_ADDR"]
            and url.removesuffix(":443") != env["BAOGATE_ORIGIN"], "OIDC origin mismatch")
    require(re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", document["provider"]) and
            re.fullmatch(r"[a-zA-Z0-9_-]{10,256}", document["client_id"]) and
            re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", document["subject"])
            and document["subject"].strip("0-"), "Invalid OIDC identifiers")
    return (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("ascii")


def read_oidc(services, path, *, installed=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
            and not info.st_mode & 0o022 and 0 < info.st_size <= 8192, "Unsafe OIDC file")
    if installed:
        require(info.st_gid == 18321 and stat.S_IMODE(info.st_mode) == 0o440, "Check OIDC file permissions")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
        require(os.path.samestat(info, os.fstat(file.fileno())), "OIDC file changed during import")
        raw = file.read(8193)
    require(len(raw) == info.st_size, "OIDC file changed during import")
    return oidc_bytes(services, json.loads(raw.decode("utf-8"), object_pairs_hook=unique))


def publish(path, data, *, replace=False):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            if not replace:
                os.fchown(fd, 0, 18321)
                os.fchmod(fd, 0o440)
            os.fsync(fd)
        if replace:
            os.replace(tmp, path)
        else:
            os.link(tmp, path)
            os.unlink(tmp)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def login_method(site, services):
    app = services["app"]
    method = app["environment"].get("BAOGATE_LOGIN", "passkey")
    marker = app.get("labels", {}).get(OIDC_PIN)
    path = site / "config/oidc.json"
    if method == "passkey":
        require(marker is None and not os.path.lexists(path), "Refusing passkey fallback on an OIDC site")
    else:
        require(method == "oidc" and marker and not os.path.lexists(site / "config/bootstrap.sha256"),
                "Inconsistent login configuration")
        data = read_oidc(services, path, installed=True)
        require(hashlib.sha256(data).hexdigest() == marker, "OIDC configuration changed")
    return method


def configure_oidc(site, stack, source):
    services = stack["services"]
    config = site / "config"
    info = config.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_gid == 18321 and
            stat.S_IMODE(info.st_mode) == 0o750, "Check the site configuration directory")
    require(all((config / name).is_file() for name in ("ca.pub", "seed.json")), "Run provision first")
    require(not os.path.lexists(site / "data/state.sqlite3") and
            not os.path.lexists(config / "bootstrap.sha256"), "Choose OIDC before first setup and startup")
    data = read_oidc(services, source)
    pin = hashlib.sha256(data).hexdigest()
    app = services["app"]
    env = app["environment"]
    labels = app.setdefault("labels", {})
    destination = config / "oidc.json"
    if env.get("BAOGATE_LOGIN", "passkey") == "passkey":
        login_method(site, services)
        env["BAOGATE_LOGIN"] = "oidc"
        labels[OIDC_PIN] = pin
        # Switch the service first. A power failure leaves OIDC required and
        # startup blocked until the identical configuration is supplied again.
        publish(site / "compose.json", (json.dumps(stack, indent=2) + "\n").encode(), replace=True)
    else:
        require(env.get("BAOGATE_LOGIN") == "oidc" and labels.get(OIDC_PIN) == pin,
                "A different login configuration already exists")
    if not os.path.lexists(destination):
        publish(destination, data)
    login_method(site, services)
    print("OIDC configured. Run up and check, then verify the owner login in a browser.")


CHECK = """
import os, sys, json
from pathlib import Path
import issuer
if os.getenv('BAOGATE_LOGIN', 'passkey') != sys.argv[1]:
    sys.exit('The running app has a different login method')
if not issuer.ready():
    sys.exit('Issuer unavailable')
if sys.argv[1] == 'oidc':
    try:
        from oidc_login import Login
        config = json.loads((Path(os.getenv('BAOGATE_CONFIG', '/config')) / 'oidc.json').read_text())
        login = Login(config, os.environ['BAOGATE_ORIGIN'])
        metadata = login.request('/.well-known/openid-configuration')
        keys = login.request('/.well-known/keys')['keys']
        expected = dict(issuer=login.issuer, token_endpoint=login.issuer + '/token',
                        authorization_endpoint=login.base + '/ui/vault/' + login.path[4:] + '/authorize',
                        jwks_uri=login.issuer + '/.well-known/keys')
        if any(metadata.get(k) != v for k, v in expected.items()) or not any(
            k.get('alg') == 'RS256' and k.get('kty') == 'RSA' and k.get('use') == 'sig' for k in keys
        ):
            raise ValueError()
    except Exception:
        sys.exit('OIDC discovery or signing key check failed')
    print('OIDC discovery and JWKS checked. Verify the account in a browser.')
"""


def init(args):
    site = args.site
    config, nginx = plan(args)
    require(not site.is_relative_to(ROOT), "Keep the site outside the source directory")
    site.mkdir(mode=0o700)
    (site / ".env").touch(mode=0o600)
    for folder, uid, gid in (("data", 18321, 18321), ("config", 0, 18321),
                             ("exchange", 18321, 18321), ("tls", 0, 101)):
        d = site / folder
        d.mkdir()
        os.chown(d, uid, gid)
        d.chmod(0o700 if uid else 0o750)
    save(site / "nginx.conf", nginx.encode(), 101)
    save(site / "provision.py", (ROOT / "provision.py").read_bytes())
    if not args.bao_url:
        d = site / "bao"
        d.mkdir()
        os.chown(d, 0, 1000)
        d.chmod(0o750)
        (site / "raft").mkdir(mode=0o700)
        os.chown(site / "raft", 100, 1000)
        save(d / "server.hcl", (HERE / "openbao.hcl").read_bytes(), 1000)
        save(d / "installer.hcl", (HERE / "installer.hcl").read_bytes(), 1000)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "365",
                        "-subj", "/CN=openbao", "-addext", "subjectAltName=DNS:openbao",
                        "-keyout", str(d / "server.key"), "-out", str(d / "server.crt")], check=True)
        for item in ("server.key", "server.crt"):
            os.chown(d / item, 0, 1000)
            (d / item).chmod(0o440)
        save(site / "trust.pem", (d / "server.crt").read_bytes())
    elif args.bao_ca:
        save(site / "trust.pem", args.bao_ca.read_bytes())
    (site / "compose.json").write_text(json.dumps(config, indent=2) + "\n")
    print("Created site. Next run prepare.")


def build(image):
    # Never send the repository or a site directory to the build daemon.
    def readable(entry):
        # Preserve readability for the unprivileged service even under a 077 checkout umask.
        entry.mode = 0o644
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = ""
        return entry

    with subprocess.Popen(["docker", "build", "--tag", image, "-"], stdin=subprocess.PIPE) as child:
        with child.stdin, tarfile.open(fileobj=child.stdin, mode="w|") as archive:
            for name in ("Dockerfile", "requirements.txt", "issuer.py", "server.py", "oidc_login.py",
                         "static/index.html", "static/style.css", "static/app.js", "static/mark.svg"):
                require(stat.S_ISREG((ROOT / name).lstat().st_mode), "Check build files")
                archive.add(ROOT / name, arcname=name, filter=readable)
        require(child.wait() == 0, "Image build failed")


def operate(args):
    site = args.site
    info = site.lstat()
    require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700, "Expected root-owned 0700 site")
    stack = json.loads((site / "compose.json").read_text(), object_pairs_hook=unique)
    services = stack["services"]

    def compose(*argv, capture=False):
        return subprocess.run(["docker", "compose", "--env-file", ".env", "-p", project(site),
                               "-f", "compose.json", *argv], cwd=site, check=True,
                              stdout=subprocess.PIPE if capture else None).stdout

    config = site / "config"
    if args.action == "prepare":
        require(not (site / "issuer.pub").exists(), "Already prepared")
        compose("config", "--quiet")
        build(services["app"]["image"])
        key = compose("run", "--rm", "-T", "--no-deps", "keygen", capture=True)
        require(key.startswith(b"-----BEGIN PUBLIC KEY-----"), "Check service key generation")
        if "openbao" in services:
            compose("up", "-d", "openbao")
        save(site / "issuer.pub", key)
        print("Saved issuer.pub. Prepare the temporary owner account before applying.")
    elif args.action == "provision":
        require((site / "issuer.pub").is_file(), "Run prepare first")
        require(not (config / "seed.json").exists(), "Site already provisioned")
        command = services["installer"]["command"] + ["--user", args.user]
        compose("run", "--rm", "--no-deps", "installer", *command, *(["--apply"] if args.apply else []))
        if args.apply:
            with os.fdopen(os.open(site / "exchange/seed.json", os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
                seed = file.read()
            ca = json.loads(seed)["ca"]
            require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", ca), "Check CA")
            save(config / "ca.pub", (ca + "\n").encode())
            save(config / "seed.json", seed)
    elif args.action == "configure-oidc":
        configure_oidc(site, stack, args.file)
    elif args.action == "setup-code":
        require(login_method(site, services) == "passkey", "Passkey setup is disabled for OIDC")
        require(all((config / name).is_file() for name in ("ca.pub", "seed.json")) and
                not os.path.lexists(site / "data/state.sqlite3"),
                "Only issue the first code after provisioning and before startup")
        code = secrets.token_urlsafe(32)
        save(config / "bootstrap.sha256", hashlib.sha256(code.encode()).hexdigest().encode())
        print(code)
    elif args.action == "up":
        for name in ("ca.pub", "seed.json"):
            require((config / name).is_file(), "Run provision first")
        require(login_method(site, services) == "oidc" or (site / "data/state.sqlite3").is_file()
                or (config / "bootstrap.sha256").is_file(), "Select a login method before startup")
        for name in ("fullchain.pem", "privkey.pem"):
            info = (site / "tls" / name).lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 101 and
                    stat.S_IMODE(info.st_mode) == 0o440, "Install TLS files with group 101 and mode 0440")
        compose("up", "-d", "--wait")
    elif args.action == "check":
        compose("exec", "-T", "app", "python", "-c", CHECK, login_method(site, services))
        print("Broker authentication and session revocation succeeded.")
    elif args.action == "compose":
        if args.command[:1] and args.command[0] not in ("stop", "ps", "logs", "config", "down", "kill"):
            login_method(site, services)
        compose(*args.command)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", type=Path)
    commands = parser.add_subparsers(dest="action", required=True)
    start = commands.add_parser("init-site")
    start.add_argument("--domain", required=True)
    start.add_argument("--bind", required=True)
    start.add_argument("--allow", action="append", required=True)
    start.add_argument("--network", default="172.31.242.0/28")
    start.add_argument("--bao-url")
    start.add_argument("--source")
    start.add_argument("--bao-ca", type=Path)
    for name in ("prepare", "setup-code", "up", "check"):
        commands.add_parser(name)
    oidc = commands.add_parser("configure-oidc", help="Import a verified OpenBao public client configuration")
    oidc.add_argument("file", type=Path)
    owner = commands.add_parser("provision")
    owner.add_argument("--user", default="baogate-installer")
    owner.add_argument("--apply", action="store_true")
    commands.add_parser("compose").add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    require(sys.platform == "linux" and os.geteuid() == 0, "Use a local Linux root terminal")
    os.umask(0o077)
    if args.action == "setup-code" or getattr(args, "apply", False):
        require(all(f.isatty() for f in (sys.stdin, sys.stdout, sys.stderr)) and not any(
            os.getenv(name) for name in ("CI", "GITHUB_ACTIONS")),
                "Use a private interactive terminal")
    args.site = args.site.resolve()
    try:
        if args.action == "init-site":
            init(args)
        else:
            operate(args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        sys.exit("Stopped. Check site files, command output and permissions before retrying.")


if __name__ == "__main__":
    main()
