"""Owner-only installation of the BaoGate issuer. Run from a private terminal.

Stop the broker before maintenance. To disable signing, remove the baogate-issuer
ACL first, then the auth/baogate/role/broker JWT role. To reduce permissions,
remove the corresponding exact sign paths from the ACL. Check active connections
separately. Previously issued SSH certificates remain usable until expiry unless
the target removes trust. Keep both CAs intact. Review deliberate revocations
before resuming installation. Use per-account principals, never a global CA.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import warnings

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import issuer as api
    from issuer import require
finally:
    sys.path.pop(0)


SSH = api.MOUNT
AUTH = "auth/" + api.AUTH
ACL = "sys/policies/acl/" + api.POLICY
JWT_ROLE = AUTH + "/role/" + api.ROLE
SSH_ROLE = SSH + "/roles/device"
SSH_TEMPLATE = dict(key_type="ca", allow_user_certificates=True, allow_host_certificates=False,
                    allow_empty_principals=False, allowed_users="*", default_user="",
                    ttl=300, max_ttl=300, allowed_extensions="permit-pty",
                    default_extensions={"permit-pty": ""}, allowed_critical_options="",
                    allow_user_key_ids=False, not_before_duration=15)


def normalized_public(text):
    require(isinstance(text, str) and len(text) < 2048, "Invalid issuer public key")
    key = ser.load_pem_public_key(text.encode("ascii"))
    require(isinstance(key, rsa.RSAPublicKey) and key.key_size == 3072 and
            key.public_numbers().e == 65537, "Expected an RSA-3072 public key")
    pem = key.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
    require(text.replace("\r\n", "\n").strip() == pem.strip(), "Unexpected public key data")
    return pem


def source_address(source):
    subnet = ipaddress.ip_network(source, strict=True)
    require(subnet.version == 4 and source == str(subnet) and subnet.prefixlen == 32 and
            not subnet.network_address.is_unspecified and not subnet.network_address.is_multicast,
            "A single broker IPv4 /32 is required")
    return source


def legacy_options(registry, mount, user):
    if registry is None and mount is None and user is None:
        return
    require(all((registry, mount, user)) and
            re.fullmatch(api.NAME + r"/data/" + api.NAME + r"(?:/" + api.NAME + r")*", registry) and
            re.fullmatch(api.NAME, mount) and mount not in {SSH, registry.split("/")[0]} and
            re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) and user != "root",
            "Supply a KV v2 API path, distinct legacy SSH mount and ordinary account")


def match_fields(actual, expected, reason):
    require(all(k in actual and actual[k] == v and type(actual[k]) is type(v)
                for k, v in expected.items()), reason)


def verify_signer(actual, principal=None):
    expected = dict(SSH_TEMPLATE)
    if principal:
        expected.update(allowed_users=principal, default_user=principal)
    match_fields(actual, expected, "SSH role does not match the restricted signer")
    require(actual.get("issuer_ref") == "default" and not any(actual.get(k) for k in (
        "default_critical_options", "default_user_template", "allowed_users_template",
        "default_extensions_template")), "Unexpected SSH role options")


def ca_key(client, mount):
    text = client.call(mount + "/config/ca")["data"]["public_key"]
    return api.ed_key(text.strip())


def legacy_targets(client, mounts, registry, mount, user):
    if registry is None:
        return []
    kv = mounts.get(registry.split("/")[0] + "/", {})
    require(kv.get("type") == "kv" and kv.get("options", {}).get("version") == "2" and
            mounts.get(mount + "/", {}).get("type") == "ssh", "Wrong legacy mount types")
    ca = ca_key(client, mount)
    data = client.call(registry)["data"]["data"]
    require(data["ca"] == ca and isinstance(data["hosts"], dict), "Registry CA mismatch")
    targets = []
    names, principals, keys, endpoints = set(), set(), {ca}, set()
    for name, host in sorted(data["hosts"].items()):
        if host["state"] != "active":
            continue
        principal, port, aliases = host["principal"], host["port"], host["aliases"]
        require(re.fullmatch(api.NAME, name) and re.fullmatch(api.NAME, principal) and
                principal not in principals and type(aliases) is list, "Invalid legacy identity")
        principals.add(principal)
        for alias in [name, *aliases]:
            require(isinstance(alias, str) and 0 < len(alias) <= 128 and alias.strip() == alias and
                    alias.isprintable() and alias.casefold() not in names, "Ambiguous target alias")
            names.add(alias.casefold())
        key = api.ed_key(host["key"])
        require(key not in keys, "Duplicated host key")
        keys.add(key)
        address = ipaddress.ip_address(host["ip"])
        require(str(address) == host["ip"] and type(port) is int and 0 < port <= 65535 and
                (address, port) not in endpoints and not (address.is_multicast or address.is_link_local
                or address.is_unspecified or address.is_loopback or "%" in host["ip"]
                or getattr(address, "ipv4_mapped", None)), "Invalid target address")
        endpoints.add((address, port))
        verify_signer(client.call(f"{mount}/roles/{principal}")["data"], principal)
        targets.append(dict(name=name, address=str(address), port=port, host_key=key,
                            principal=principal, user=user, ca=ca, aliases=aliases))
    return targets


def policy(mount, targets):
    # OpenBao SSH uses an exact list or "*". Enforce the device prefix again at
    # the ACL, and require a single principal. The broker checks its exact syntax.
    lines = ['path "auth/token/revoke-self" { capabilities = ["update"] }']
    paths = [(SSH + "/sign/device", "baogate-*")]
    paths.extend((mount + "/sign/" + t["principal"], t["principal"]) for t in targets)
    for path, principal in paths:
        lines.append(f'''path "{path}" {{
  capabilities = ["update"]
  required_parameters = ["public_key", "valid_principals", "ttl", "cert_type"]
  allowed_parameters = {{
    "public_key" = ["ssh-ed25519 *"]
    "valid_principals" = ["{principal}"]
    "ttl" = ["5m"]
    "cert_type" = ["user"]
  }}
  denied_parameters = {{ "valid_principals" = ["*,*", "* *"] }}
}}''')
    return "\n".join(lines)


def listed(client, path):
    reply = client.call(path, method="LIST", missing=True)
    return [] if reply is None else reply["data"]["keys"]


def jwt_role(source):
    return dict(role_type="jwt", user_claim="sub", bound_subject=api.SUBJECT,
                bound_audiences=[api.AUDIENCE], token_policies=[api.POLICY],
                token_no_default_policy=True, token_bound_cidrs=[source],
                token_ttl=api.TTL, token_max_ttl=api.TTL, token_explicit_max_ttl=api.TTL,
                token_type="service", clock_skew_leeway=-1, expiration_leeway=-1,
                not_before_leeway=-1)


def verify_jwt_role(readback, role):
    result = dict(readback)
    result["token_bound_cidrs"] = [str(ipaddress.ip_network(x)) for x in result["token_bound_cidrs"]]
    match_fields(result, role, "JWT role scope mismatch")
    require(not any(result.get(k) for k in ("token_period", "groups_claim", "claim_mappings")),
            "Unexpected JWT options")


def verify_config(config, public):
    require(config["bound_issuer"] == api.ISSUER and config["jwt_supported_algs"] == ["RS256"] and
            [normalized_public(key) for key in config["jwt_validation_pubkeys"]] == [public] and
            not any(config.get(k) for k in ("jwks_url", "oidc_discovery_url", "default_role")),
            "JWT configuration mismatch")


def provision(client, public, source, registry=None, legacy_mount=None, legacy_user=None):
    """Create missing owned components, never replace a key or rewrite an existing role."""
    public = normalized_public(public)
    source = source_address(source)
    legacy_options(registry, legacy_mount, legacy_user)
    mounts = client.call("sys/mounts")["data"]
    auth = client.call("sys/auth")["data"]
    targets = legacy_targets(client, mounts, registry, legacy_mount, legacy_user)
    expected = policy(legacy_mount, targets)
    role = jwt_role(source)
    owner = "BaoGate v1 " + hashlib.sha256((public + source).encode()).hexdigest()
    ssh_entry, jwt_entry = mounts.get(SSH + "/"), auth.get(api.AUTH + "/")
    for entry, kind in ((ssh_entry, "ssh"), (jwt_entry, "jwt")):
        if entry is not None:
            match_fields(entry, {"type": kind, "description": owner}, "Mount ownership mismatch")
    acl = client.call(ACL, missing=True)
    if acl is not None:
        require(ssh_entry and acl["data"]["policy"].strip() == expected, "Policy conflict")
    if jwt_entry:
        require(ssh_entry and acl, "Incomplete or disabled issuer. Review existing authorization")
        match_fields(jwt_entry["config"], {"default_lease_ttl": api.TTL, "max_lease_ttl": api.TTL},
                     "JWT mount lifetime mismatch")
    if not ssh_entry:
        client.call("sys/mounts/" + SSH, {"type": "ssh", "description": owner})
    issuers = listed(client, SSH + "/issuers")
    roles = listed(client, SSH + "/roles")
    require(len(issuers) <= 1 and roles in ([], ["device"]), "Unexpected SSH configuration")
    if not issuers:
        require(not roles and not acl and not jwt_entry, "Missing SSH issuer, refusing to rotate")
        try:
            ca_key(client, SSH)
        except api.NoIssuer:
            client.call(SSH + "/config/ca", {"generate_signing_key": True, "key_type": "ed25519"})
        else:
            raise api.Error("Issuer inventory inconsistent. Refusing to rotate")
    ca = ca_key(client, SSH)
    if legacy_mount:
        require(ca_key(client, legacy_mount) != ca, "SSH CAs must be distinct")
    if not roles:
        require(not acl and not jwt_entry, "Existing signer disabled, refusing to re-enable")
        client.call(SSH_ROLE, SSH_TEMPLATE)
    verify_signer(client.call(SSH_ROLE)["data"])
    if not acl:
        client.call(ACL, {"policy": expected})
        require(client.call(ACL)["data"]["policy"].strip() == expected, "Policy readback mismatch")
    if not jwt_entry:
        client.call("sys/auth/" + api.AUTH, {"type": "jwt", "description": owner,
                    "config": {"default_lease_ttl": api.TTL, "max_lease_ttl": api.TTL}})
        created = client.call("sys/auth")["data"][api.AUTH + "/"]
        match_fields(created, {"type": "jwt", "description": owner}, "JWT mount mismatch")
        match_fields(created["config"], {"default_lease_ttl": api.TTL, "max_lease_ttl": api.TTL},
                     "JWT mount lifetime mismatch")
    require(set(listed(client, AUTH + "/role")) <= {api.ROLE}, "Unrecognized JWT roles")
    config = client.call(AUTH + "/config", missing=True)
    existing = client.call(JWT_ROLE, missing=True)
    if config is None:
        require(existing is None, "Existing JWT role lacks verification keys")
        client.call(AUTH + "/config", {"bound_issuer": api.ISSUER, "jwt_validation_pubkeys": [public],
                                       "jwt_supported_algs": ["RS256"]})
        config = client.call(AUTH + "/config")
    verify_config(config["data"], public)
    if existing is None:
        client.call(JWT_ROLE, role)
    verify_jwt_role(client.call(JWT_ROLE)["data"], role)
    return {"ca": ca, "targets": targets}


def owner_login(client, user):
    require(all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)) and
            not any(os.environ.get(k) for k in ("CI", "GITHUB_ACTIONS")),
            "Use a private interactive owner terminal")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass("OpenBao password: ")
    try:
        auth = client.call("auth/userpass/login/" + user, {"password": password})["auth"]
    finally:
        del password
    client.token = auth["client_token"]
    require(client.token and (auth.get("metadata") or {}).get("username") == user and
            "root" not in auth["policies"], "Unexpected identity or root access")


def run(args):
    client = api.Client(args.url)
    require(not client.internal and re.fullmatch(api.NAME, args.user), "Owner login requires HTTPS")
    public = normalized_public(args.public_key.read_text(encoding="ascii"))
    source_address(args.source)
    legacy_options(args.registry, args.legacy_mount, args.legacy_user)
    require(not os.path.lexists(args.out) and args.out.parent.is_dir(), "Choose a new output file")
    if not args.apply:
        print("Local preview only. Use --apply from a private terminal to install the issuer.")
        return
    try:
        owner_login(client, args.user)
        output = provision(client, public, args.source, args.registry, args.legacy_mount, args.legacy_user)
    finally:
        try:
            client.revoke()
        except Exception:
            raise api.Error("Owner session revocation unconfirmed. Check OpenBao immediately") from None
    with os.fdopen(os.open(args.out, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600),
                   "w", encoding="utf-8") as file:
        json.dump(output, file, ensure_ascii=False, indent=2)
        file.write("\n")
    print("Issuer configured. Owner session revoked. Active legacy targets", len(output["targets"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("url", "user", "source"):
        parser.add_argument("--" + name, required=True)
    for name in ("public-key", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("registry", "legacy-mount", "legacy-user"):
        parser.add_argument("--" + name)
    parser.add_argument("--apply", action="store_true")
    try:
        run(parser.parse_args())
    except api.Error as error:
        print("Stopped.", error, file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        print("Stopped. Check installation state and inputs before retrying.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
