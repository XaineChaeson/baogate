"""Offline owner passkey recovery for a Linux BaoGate Compose site.

Read docs/recovery.md first. Stop the stack, make a fresh private cold copy
and keep the existing issuer, SSH CAs, device trust and authorization records.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time


BROKER = 18321
ROOT = Path(__file__).resolve().parents[1]
DB = "data/state.sqlite3"
BOOTSTRAP = "config/bootstrap.sha256"


class RecoveryError(Exception):
    pass


def require(ok, message):
    if not ok:
        raise RecoveryError(message)


def require_terminal():
    require(sys.platform == "linux" and os.geteuid() == 0, "Use a local Linux root terminal.")
    require(all(s.isatty() for s in (sys.stdin, sys.stdout, sys.stderr)) and not any(
        os.getenv(k) for k in ("CI", "GITHUB_ACTIONS")),
        "Use an unrecorded private owner terminal.")


def ownership(info, uid, mode=None, gid=None):
    require(info.st_uid == uid and not info.st_mode & 0o022 and
            (mode is None or stat.S_IMODE(info.st_mode) == mode) and
            (gid is None or info.st_gid == gid), "Unexpected owner or file permissions.")


def checked(path, directory=False, uid=0, mode=None, gid=None):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) if directory else
            (stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
            "Expected ordinary directories and independent regular files.")
    ownership(info, uid, mode, gid)
    return info


def check_tree(site):
    require(site.is_absolute() and ".." not in site.parts and not site.is_relative_to(ROOT)
            and not ROOT.is_relative_to(site), "Use absolute site paths outside the checkout.")
    for ancestor in reversed(site.parents):
        checked(ancestor, directory=True)
    checked(site, directory=True, mode=0o700)
    checked(site / "config", directory=True, mode=0o750, gid=BROKER)
    require(not os.path.lexists(site / "config/oidc.json"),
            "OIDC login is managed in OpenBao. See docs/oidc.md.")
    checked(site / "data", directory=True, uid=BROKER, mode=0o700, gid=BROKER)
    checked(site / "data/issuer.pem", uid=BROKER, mode=0o600)
    checked(site / DB, uid=BROKER)
    for name in ("compose.json", "issuer.pub", "config/ca.pub", "config/seed.json"):
        checked(site / name)
    if os.path.lexists(site / BOOTSTRAP):
        checked(site / BOOTSTRAP, mode=0o440, gid=BROKER)
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.lexists(site / (DB + suffix)):
            checked(site / (DB + suffix), uid=BROKER)


def check_stopped(site):
    # Match the project naming in site.py. Never use a remote Docker context.
    project = "bg-" + hashlib.sha256(str(site).encode()).hexdigest()[:12]
    args = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "container", "ls",
            "--all", "--filter", "label=com.docker.compose.project=" + project,
            "--format", '{{.Label "com.docker.compose.service"}} {{.State}}']
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=12,
                            check=True, text=True, env={"PATH": "/usr/bin:/bin", "HOME": "/root"})
    records = [line.split() for line in result.stdout.splitlines()]
    require(records and all(len(r) == 2 and r[1] == "exited" for r in records)
            and {"app", "gateway"} <= {r[0] for r in records},
            "Expected the original Compose project with all its containers stopped.")


def require_passkey(site):
    app = json.loads((site / "compose.json").read_text(encoding="utf-8"))["services"]["app"]
    require(app["environment"].get("BAOGATE_LOGIN", "passkey") == "passkey"
            and "org.baogate.oidc-sha256" not in app.get("labels", {})
            and not os.path.lexists(site / "config/oidc.json"),
            "Only local passkey sites can be reset. See docs/oidc.md.")


def checksum(path):
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    return digest.digest()


def preflight(site, backup):
    require(not site.is_relative_to(backup) and not backup.is_relative_to(site),
            "The backup must be independent of the site.")
    check_tree(site)
    check_tree(backup)
    require(not site.samefile(backup), "The backup must be independent of the site.")
    check_stopped(site)
    # Check affected files and site identity. The owner separately verifies the
    # complete backup. This tool never reads broker or TLS private keys.
    for name in (DB, DB + "-wal", DB + "-shm", DB + "-journal", BOOTSTRAP,
                 "compose.json", "issuer.pub", "config/ca.pub", "config/seed.json"):
        original, saved = site / name, backup / name
        if not os.path.lexists(original) and not os.path.lexists(saved):
            continue
        require(original.exists() and saved.exists() and not original.samefile(saved) and
                checksum(original) == checksum(saved), "Cold copy mismatch. Check the backup.")


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_hash(fd):
    os.fchown(fd, 0, BROKER)
    os.fchmod(fd, 0o440)


def replace_digest(path, code):
    fd, tmp = tempfile.mkstemp(prefix=".recovery-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(hashlib.sha256(code.encode("ascii")).hexdigest().encode("ascii"))
            file.flush()
            private_hash(file.fileno())
            os.fsync(file.fileno())
        os.replace(tmp, path)
        fsync_dir(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def validate_db(con):
    require(con.execute("PRAGMA integrity_check").fetchall() == [("ok",)] and
            not con.execute("PRAGMA foreign_key_check").fetchall(), "Database integrity check failed.")
    tables = dict(con.execute("SELECT name,sql FROM sqlite_schema WHERE type='table'"))
    base = {"admin", "sessions", "flows", "devices", "grants", "events", "flags", "limits"}
    accounts = {"ssh_accounts": "id target user created", "account_grants": "client account"}
    # The previous schema had neither table. Refuse an interrupted migration.
    require(set(tables) in (base, base | set(accounts))
            and all(sql.upper().startswith("CREATE TABLE ") for sql in tables.values())
            and not con.execute("SELECT 1 FROM sqlite_schema WHERE type IN ('trigger','view')").fetchone(),
            "Unexpected database schema. Stop and verify the server version.")
    definitions = {"admin": "id kid pub counter", "sessions": "digest csrf expiry",
                   "flows": "id purpose binding challenge expiry", "events": "id at action name"}
    if "ssh_accounts" in tables:
        definitions.update(accounts)
    for name, columns in definitions.items():
        require([row[1] for row in con.execute("PRAGMA table_info(" + name + ")")] == columns.split(),
                "Unexpected table definition.")
    require(con.execute("SELECT id FROM admin").fetchall() in ([], [(1,)]),
            "Unexpected administrator state.")


def write_scope(action, table, column, database, trigger):
    if action == sqlite3.SQLITE_DELETE:
        allowed = table in {"admin", "sessions", "flows"}
    elif action == sqlite3.SQLITE_INSERT:
        allowed = table == "events"
    elif action == sqlite3.SQLITE_UPDATE:
        allowed = False
    else:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_OK if allowed and database == "main" and not trigger else sqlite3.SQLITE_DENY


def rotate(site):
    """Caller holds a maintenance window with all containers stopped."""
    code = secrets.token_urlsafe(32)
    uri = (site / DB).as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, timeout=0, isolation_level=None)) as con:
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA synchronous=FULL")
        con.execute("PRAGMA secure_delete=ON")
        con.execute("PRAGMA locking_mode=EXCLUSIVE")
        with con:
            con.execute("BEGIN EXCLUSIVE")
            validate_db(con)
            con.set_authorizer(write_scope)
            con.execute("DELETE FROM sessions")
            con.execute("DELETE FROM flows")
            con.execute("DELETE FROM admin")
            con.execute("INSERT INTO events(at,action,name) VALUES(?, 'admin_reset', 'owner')",
                        (int(time.time()),))
            # Publish the new hash before committing. An unbound site must
            # never accept the previous bootstrap code after a crash.
            replace_digest(site / BOOTSTRAP, code)
        require(not any(con.execute("SELECT 1 FROM " + table).fetchone()
                        for table in ("admin", "sessions", "flows")), "Post-reset verification failed.")
    fsync_dir(site / "data")
    require((site / BOOTSTRAP).read_bytes() == hashlib.sha256(code.encode()).hexdigest().encode(),
            "Setup file verification failed.")
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", type=Path)
    parser.add_argument("--backup", type=Path, required=True, help="Private, independent cold copy")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        require_terminal()
        os.umask(0o077)
        preflight(args.site, args.backup)
        if not args.apply:
            print("Offline file checks passed. No changes. Confirm the complete backup before --apply.")
            return 0
        require_passkey(args.site)
        print("This removes the administrator passkey, sessions and pending challenges.")
        print("Device keys, SSH accounts, grants, SSH CAs and running SSH connections remain valid.")
        require(input("Type RESET after verifying the full offline backup > ") == "RESET", "Cancelled.")
        preflight(args.site, args.backup)
        require_passkey(args.site)
        code = rotate(args.site)
        print("Recovery code for the verified HTTPS site. Use within four hours.")
        print(code, flush=True)
    except RecoveryError as error:
        print(error, file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        print("Recovery incomplete or unconfirmed. Keep the site offline and follow docs/recovery.md.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
