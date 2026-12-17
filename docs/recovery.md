# Recover the local administrator

Use this procedure for a lost BaoGate administrator passkey or an expired setup code on an existing [standalone site](standalone.md) configured for local passkeys. It requires control of the Linux Docker host. There is no network reset endpoint.

**For OpenBao login, follow [OIDC recovery](oidc.md#recovery-and-revocation).** The local reset tool refuses OIDC sites. A setup code cannot restore an OpenBao account or change its entity assignment.

**A reset removes the site's registered passkey and invalidates every administrator session and outstanding WebAuthn or device challenge.** It records an `admin_reset` event. The old authenticator may still show its local passkey, but the recovered site will no longer accept it.

The tool preserves device registrations, target identities, grants, previous events, import state and throttling records. It leaves the broker's `data/issuer.pem`, SSH CAs, server and client keys, TLS files, OpenBao policies, tokens, storage and unseal material alone. Device authorizations resume when the app is back online. Already issued certificates and established SSH connections can survive the maintenance window.

If you suspect compromise, isolate the site, preserve evidence and review active SSH sessions and grants. Suspend broker signing in OpenBao using an independent owner path. Resetting one passkey cannot revoke a copied broker key or undo earlier grants.

## Prepare a maintenance window

- Use a trusted checkout matching the deployed schema. Work from its root in a private, unrecorded Linux root terminal with Python 3.10 or newer. Disable terminal capture and shell tracing. Use a trusted, synchronized host clock.
- Use the original absolute site path, the rootful local Docker daemon at `/var/run/docker.sock`, and `/usr/bin/docker`. The generated Compose project must still exist. The tool checks for stopped `app` and `gateway` containers and refuses a running, missing or unfamiliar project. Keep all other processes that use this site stopped, including restart automation.
- Use a local filesystem that preserves numeric ownership, modes and SQLite locking. The site and its cold copy must be separate root-owned 0700 directories outside the checkout. Use real directories under root-owned parents without group or public write access. The stock `data` directory is 0700 owned by UID and GID 18321. The `config` directory is 0750 owned by root with GID 18321. Do not loosen permissions to pass checks.
- Verify independent administrative access to the host and OpenBao. For local OpenBao, confirm access to the required unseal shares **before** stopping it. Obtain a current, verified encrypted Raft snapshot through your normal backup procedure. Store unseal shares separately. For an external OpenBao service, verify its separate backup and recovery arrangements.
- Restrict access to the management gateway to the recovering operator while rebinding. Arrange independent device access in case the gateway cannot be restarted.

## Make a complete offline backup

Stop on any error. Replace the example paths. The backup destination must already be mounted encrypted storage controlled by the owner, preferably independent of the site disk. Verify the mount and available space first.

```sh
umask 077
SITE=/srv/baogate-site
gate() { python3 -I deploy/site.py "$SITE" "$@"; }
gate compose stop
gate compose ps --all
```

Verify that every service has exited, including local OpenBao if present. Keep the stopped containers so the tool can check their status. Do not run Compose `down`, delete volumes or create a fresh site.

```sh
BACKUP_ROOT=$(mktemp -d /mnt/encrypted-backups/baogate.XXXXXXXX) &&
  BACKUP="$BACKUP_ROOT/site" &&
  cp -a -- "$SITE" "$BACKUP" &&
  diff -qr --no-dereference -- "$SITE" "$BACKUP"
```

Check each command's exit status. If creating the backup directory fails, stop immediately. Verify the copy with your backup system, including ownership, permissions and extended attributes. Preserve the **entire** directory including hidden files, SQLite and any WAL or SHM files, broker key, public issuer key, config, TLS materials, exchange files, generated Compose and gateway files, and any local OpenBao configuration and Raft directory. Keep an independently tested restore procedure. Treat the copy as credential-bearing and retain it encrypted and offline.

The recovery utility compares the database, sidecars, setup hash and selected public site files with this copy. It checks the broker key's file type and access mode without reading its contents. The operator must verify the remaining backup material.

## Rebind the owner

Run the first command for offline file and container checks only. Review the result and use the second command to proceed.

```sh
python3 -I deploy/recover.py "$SITE" --backup "$BACKUP"
python3 -I deploy/recover.py "$SITE" --backup "$BACKUP" --apply
```

Type `RESET` only after verifying the full cold copy. The tool checks the schema and database integrity, opens an exclusive SQLite transaction, invalidates previous sessions and challenges, clears the old registration and atomically replaces `config/bootstrap.sha256` before committing. It shows a fresh random code once, after verification. Only a digest is stored. Never put the code in a command, URL, message, log or synced clipboard.

1. If OpenBao runs in this stack, start only that service with `gate compose start openbao`. Follow your established interactive unseal procedure and verify that it is healthy. Never initialize the existing OpenBao again. For external OpenBao, confirm it is still available.
2. Start BaoGate with `gate up`, verify the containers with `gate compose ps` and confirm broker authentication with `gate check`.
3. Open the original HTTPS origin in a trusted browser. Enter the fresh setup code within four hours of generation. Register the replacement administrator passkey and complete local user verification.
4. Sign out and sign back in. Verify that the former administrator session cannot perform management operations. Check the recovery event, device identities, grants, revocations and broker health. Test an authorized connection and an unauthorized request using approved test devices.
5. Remove only the setup hash at `$SITE/config/bootstrap.sha256` after successful sign-in. Restore normal gateway access after reviewing the site. Protect the new authenticator and retain an offline recovery path.

## If recovery stops or the code expires

- **Preflight failed.** Check the exact site path, container state, backup consistency, permissions and deployed version. Keep the original data intact. A missing database or an unexpected schema requires a separate restore or migration review.
- **Interrupted after confirmation.** Keep the stack stopped. File replacement and the database commit have separate durability boundaries. The old registration may still be in place, or the site may be waiting for a fresh passkey. The previous hash may already have changed. Preserve the original backup, take a separate fresh cold copy of the current state, verify integrity and repeat the procedure. Discard any uncertain code.
- **Lost, expired or exposed code.** Immediately restrict access and stop the stack. Take a new independent cold copy and repeat the reset, including when no administrator is registered yet. This replaces the hash and clears previously issued challenges. Never extend a code by touching its file or restore an older setup hash.
- **Storage damage.** Use an isolated restore environment and the verified complete backup. Reconcile all later revocations before allowing client traffic. A restored database can revive old administrator sessions, grants and setup state. Repeat the offline reset on the recovered site before bringing it back. Keep the original site path and project identity. Involve the OpenBao owner if its separate storage is damaged. Never regenerate the broker key or rotate an SSH CA as part of passkey recovery.
