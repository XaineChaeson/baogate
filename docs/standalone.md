# Run a private BaoGate site on Linux

This recipe builds a single-host Docker Compose stack. Choose a new OpenBao 2.7.3 instance with [integrated Raft storage](https://openbao.org/docs/configuration/storage/raft/) or an existing HTTPS instance. New sites start with an empty device list. You retain custody of all OpenBao recovery materials. The bundled OpenBao uses a local BaoGate administrator passkey. An existing HTTPS OpenBao also supports [single-account OIDC login](oidc.md). Choose your login method after provisioning and before the first startup.

## 1. Create the site

Use a trusted Linux host with rootful Docker Engine, Compose v2 with `up --wait`, Python 3.10+, OpenSSL 3 and synchronized clocks. This recipe assumes local Docker, standard UID mapping, a local filesystem and a trusted root-owned parent directory. Review container images and resolve tags to verified digests in the generated Compose file before starting. The [OpenBao image](https://openbao.org/docs/install/) runs with memory locking disabled. Disable swap on the host or encrypt it. This is a single point of failure.

Choose a durable DNS name. Point it at a private interface reachable from your management devices and clients. Use a certificate trusted on all of them. Passkeys are tied to the site name. Restrict TCP 443 on the host and upstream firewall. Check Docker's published-port rules, including access from other interfaces. Keep the site directory outside the checkout and backups out of source control.

Run these commands from the repository root in a private, unrecorded root terminal. Replace the reserved examples and file paths with your own. Choose **one** of the two initialization commands. Repeat `--allow` for each source range that should reach the site.

```sh
SITE=/srv/baogate-site
gate() { python3 -I deploy/site.py "$SITE" "$@"; }

# New, local OpenBao
gate init-site --domain gate.example.org --bind 192.0.2.20 --allow 192.0.2.0/24
```

For an existing OpenBao, use the **broker's actual source address as observed by OpenBao**, including any outbound NAT. Use a dedicated, stable source. A shared NAT or TLS proxy address weakens the IP restriction. Supply `--bao-ca` only for a private trust chain.

```sh
gate init-site --domain gate.example.org --bind 192.0.2.20 --allow 192.0.2.0/24 \
  --bao-url https://bao.example.org:8200 --source 198.51.100.6/32 \
  --bao-ca /secure/pki/bao-ca.pem
```

The default Docker subnet is `172.31.242.0/28`. Change it with `--network` if it overlaps any route. The gateway has address .2 and replaces incoming source headers. BaoGate checks that exact peer via `BAOGATE_PROXY`. The local issuer binds tokens to .3/32. Only the gateway publishes a port. The local [OpenBao listener](https://openbao.org/docs/configuration/listener/tcp/) uses TLS even on the [internal Compose network](https://docs.docker.com/reference/compose-file/networks/). For external OpenBao restrict the additional egress bridge to the required destination using host firewall rules.

```sh
install -o root -g 101 -m 0440 /secure/pki/fullchain.pem "$SITE/tls/fullchain.pem"
install -o root -g 101 -m 0440 /secure/pki/privkey.pem "$SITE/tls/privkey.pem"
gate compose config --quiet
gate prepare
```

Preparation builds from an explicit file list, starts the local OpenBao service if selected, and creates the broker key as UID 18321. The public part is `issuer.pub`. Its private part lives in the mode 0700 `data` directory. Never send that directory to another client or an image builder. The one-shot installer has no mount of it.

## 2. Establish owner control

**Existing OpenBao** — skip initialization. Have the owner review `deploy/installer.hcl` and assign its temporary privileges to a dedicated, non-root [userpass account](https://openbao.org/docs/auth/userpass/) at `auth/userpass`. Use the default namespace. Reserve the new `baogate-ssh` engine, `auth/baogate` method and `baogate-issuer` policy. Stop if any belong to another installation. Continue at step 3.

**New OpenBao** — check status first. A sealed status can return exit 2. Only run [operator init](https://openbao.org/docs/commands/operator/init/) on a confirmed uninitialized server. The following interactive commands display sensitive initial material directly in the private terminal. The operator must securely distribute five shares and protect the initial root token separately. Use the documented PGP options when distributing shares to custodians. Keep secrets out of shell arguments, logs, support requests and this repository.

```sh
gate compose exec openbao bao status
gate compose exec openbao bao operator init -key-shares=5 -key-threshold=3
gate compose exec openbao bao operator unseal
gate compose exec openbao bao operator unseal
gate compose exec openbao bao operator unseal
gate compose exec openbao bao status
```

Enter a different share at each hidden prompt. Confirm the server is unsealed. Establish a durable, independently tested operator path, audit logging and recovery procedure before revoking initial root access. Follow the [OpenBao production guidance](https://openbao.org/docs/). Use a private OpenBao shell for the temporary installer. The next block assumes a fresh instance and a unique installer account. Run each command separately and stop on errors.

```sh
gate compose exec openbao sh
```

Inside the container, use the owner token only for this shell. Supply a unique random temporary password at the second hidden prompt and retain it until step 3. Never enable command tracing.

```sh
umask 077
printf 'Owner token: '
read -r -s BAO_TOKEN
export BAO_TOKEN
bao auth enable userpass
bao policy write baogate-install /etc/bao/installer.hcl
printf 'Temporary installer password: '
read -r -s installer_password
printf '%s' "$installer_password" | bao write auth/userpass/users/baogate-installer \
  password=- token_policies=baogate-install token_no_default_policy=true \
  token_ttl=5m token_max_ttl=5m
unset installer_password BAO_TOKEN
exit
```

## 3. Authorize the broker

The preview checks local inputs only. The second command prompts for the temporary installer password, creates or validates the issuer and revokes its installer session. Substitute `--user NAME` on both commands if applicable.

```sh
gate provision
gate provision --apply
```

Review the issuer, policy and JWT role in OpenBao. Immediately retire the temporary account and policy using your independent OpenBao path. For the dedicated example only, run these commands in an authenticated owner shell, then unset the owner token and exit.

```sh
bao delete auth/userpass/users/baogate-installer
bao policy delete baogate-install
```

If provisioning fails, confirm installer session revocation, examine the reported stage and audit records, and check partial state before retrying. Keep existing CAs and roles intact. Correct an incorrect observed /32 through a reviewed migration. Avoid broadening that range to resolve a denial.

## 4. Choose one administrator login

**Existing HTTPS OpenBao with OIDC.** Follow the [OIDC procedure](oidc.md) to register a dedicated public client and one administrator entity. Import the four public configuration fields using `gate configure-oidc /root/baogate-oidc.json`. Skip the setup code. Never use the short-lived SSH installer account as the administrator identity.

**Local passkey.** This is the default for new sites. Run `gate setup-code` only for this method. The random code appears once on your private terminal and expires after four hours. Only its hash is saved.

## 5. Start the gateway and enroll devices

```sh
gate up
gate check
gate compose ps
```

For OIDC, sign in using the intended OpenBao account and perform the [browser checks](oidc.md#verify-the-login). For passkeys, enter the setup code at the exact HTTPS origin, register your administrator passkey, sign out and verify that you can sign in again. Then remove `$SITE/config/bootstrap.sha256`. The service reads `config` through a read-only mount. Removing the hash leaves the enrolled passkey intact. Protect your authenticator's recovery mechanism.

`gate check` tests broker login and session revocation. Verify actual issuance and SSH separately with the [client instructions](../client/README.md). Enroll one client and one target. Compare fingerprints with the enrolling machines and approve only their intended direction. Confirm an unapproved pair is denied, verify a permitted connection, then remove that permission and check that fresh issuance stops. Test gateway denial from a disallowed source. Keep independent recovery access throughout.

## Operations

- For a lost administrator credential, use [passkey recovery](recovery.md) or [OpenBao OIDC recovery](oidc.md#recovery-and-revocation), according to the configured method. An OIDC failure never enables local passkey setup.
- After a host restart run `gate compose ps`, check OpenBao status, perform interactive unseal if needed, and run `gate check`. Never initialize an existing site again.
- Renew the edge certificate ahead of expiry. Replace both files with the same ownership, then run `gate compose exec gateway nginx -t` and `gate compose exec gateway nginx -s reload`. The internal self-signed server certificate expires after 365 days. Plan a maintenance window to rotate its key and certificate together, update the public `trust.pem`, recreate containers to refresh mounts, unseal and verify. Keep the SSH CA unchanged.
- Keep encrypted, access-controlled [Raft snapshots](https://openbao.org/docs/commands/operator/raft/) and separate unseal material. Stop `gateway` and `app` for a consistent backup of the complete SQLite directory, broker key, public config, TLS materials and generated Compose files. Test restores in isolation. Reconcile subsequent revocations before resuming traffic. Preserve the site path, which determines the Compose project name.
- To take the site offline run `gate compose stop gateway app`. To suspend signing independently remove the dedicated issuer policy and broker JWT role through owner control. Revocation stops fresh issuance. Existing certificates can remain valid for five minutes, and live SSH sessions require separate handling.
