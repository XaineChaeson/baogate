# BaoGate on one machine

Copy `baogate.py` to a trusted local directory. Use Python 3.9 or newer, the
`cryptography` package (41 or newer), and OpenSSH client 8.5 or newer.
Run the client as the OS user who will use it. Replace `gateway.example.org`
with your HTTPS gateway. Its TLS certificate must be trusted by Python.

```sh
python -m pip install "cryptography>=41"
python baogate.py --server https://gateway.example.org join
```

The approver should compare the displayed device fingerprint and, for targets,
the SSH host fingerprint out of band before granting access. The client waits
up to 300 seconds. Run `join` again
to resume, or use `--wait 0` to submit and return. Pending enrollment exits
with code 2. `init` is an alias for `join`. Pass `--name laptop` if the
hostname is unsuitable. Names start with a lowercase letter and may include
digits or hyphens, up to 40 characters. The global `--server` option precedes
the subcommand. Alternatively set `BAOGATE_URL`. The first join saves the URL
and identity. Changing either requires a separate enrollment.

```sh
python baogate.py status
python baogate.py list
python baogate.py doctor build-host
python baogate.py go build-host
python baogate.py go build-host uname -a
```

Use a target name or one of its aliases. Each connection obtains a short SSH
user certificate for a fresh Ed25519 key, checks its CA and principal and pins
the server's Ed25519 host key. The client invokes the system OpenSSH executable
and ignores local SSH configuration and agents. For additional CA pinning,
include `--ca-fingerprint SHA256:...` on first join. Repeat this option once
for each independently verified CA in a mixed directory. `list` shows all
authorized targets and flags untrusted CAs. Connections to an untrusted CA
stop before certificate issuance. Without pins, the authenticated gateway
supplies the trusted CAs.

## Current permissions

`status` reports the current role from the gateway. The original enrollment
mode and local device identity stay unchanged when an administrator changes
this role. Older gateways that omit the role use the original mode.

| Role | Access while active |
| --- | --- |
| `client` | Initiate connections to granted targets |
| `target` | Receive connections only |
| `both` | Initiate and receive connections |
| `off` | Paused |

An active target reassigned to `both` or `client` can use `list`, `doctor`
and `go` with its original device identity. The approved target list still
controls where it can connect.

## Request client access from an imported Linux target

For the first enrollment under a local Linux user, supply the exact imported
target name. Run this as the user who will initiate connections, without sudo.

```sh
python3 baogate.py --server https://gateway.example.org join --attach build-host
```

The client signs a new client application with that user's device key. It
includes only the public host key from `/etc/ssh/ssh_host_ed25519_key.pub`.
It never opens the SSH host private key or changes SSH configuration. The
public key alone cannot authorize access. An administrator must independently
compare the device and host fingerprints and approve the request. Run `join`
again as the same user to resume. A changed host key or conflicting local
enrollment stops the request.

## Local identity

Site launchers can supply one or more global `--trusted-ca SHA256:...` options
before the subcommand. These apply even to an existing unpinned identity. A
saved pin outside this set stops the operation. Verify all pins independently.

On Windows, the client requests a persistent signing key from the TPM through
Windows PowerShell and CNG. If creation fails, the default fallback is an
Ed25519 key protected with Windows CurrentUser DPAPI. Add `--require-tpm` on
first join to disallow fallback. An existing TPM identity never downgrades.
Windows state lives in `%LOCALAPPDATA%\BaoGate\device.json`. The directory and
file must be owned by the current user. Allowed access is limited to that user
(including Windows OWNER RIGHTS), SYSTEM and local administrators. Upgrading
the script leaves existing ACLs and device keys in place. On Unix, protect
`~/.baogate` (0700) and its `device.json` (0600). The latter contains a
private key. Never share this file. Programs running as the same OS user can
request signatures. Revoke lost or compromised devices on the server.

## Enroll a Linux SSH target

Run from a trusted root console on a Linux host with OpenSSH server, a local
Ed25519 host key, and standard shadow-utils. Use the target's reachable IP.
The documentation address below must be replaced. Use `--mode both` if this
same root identity also needs permission to initiate connections.

Review the SSH daemon settings for the dedicated account first. It needs a
single authorized keys path, strict file checks, Ed25519 certificates and
public-key-only login. Some distributions enable a second keys file by
default. A typical per-user section at the end of `sshd_config` is

```text
Match User baogate
    AuthorizedKeysFile .ssh/authorized_keys
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
```

External key or principal commands, principal files, global SSH user CA trust
and host-based, GSSAPI or Kerberos login must be disabled for this account.
The installer runs `sshd -t` and `sshd -T -C` with representative IPv4 and
IPv6 client addresses. Review additional address-specific Match rules and
confirm that the running daemon uses the verified configuration. BaoGate
does not edit or restart the daemon.

```sh
python3 baogate.py --server https://gateway.example.org join --mode target --address 192.0.2.10 --name build-host
```

After approval, the local process creates a dedicated `baogate` account with
a disabled password, a root-owned home at `/var/lib/baogate/target` and one
restricted, principal-specific CA trust entry. Account creation starts in
the expired state. The installer checks group membership, password lock and
sudo denial before enabling access. It refuses to adopt an existing user,
home or unrelated SSH trust file. On validation errors it rolls back objects
created during the attempt. Run `doctor` from an authorized client to test
actual login. To resume after approval, run `join` from the same trusted
root console. `status` and `list` never perform local installation.

For removal, revoke the device and its grants on the server, end existing
sessions and run `python3 baogate.py remove-target` locally as root. This
offline command removes the matching trust entry and local account. It does
not recursively delete files or remove the enrollment record. Server
revocation alone cannot terminate open SSH sessions or invalidate certificates
already issued to clients.
