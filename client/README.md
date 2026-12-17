# BaoGate on one machine

Copy `baogate.py` to a trusted local directory. Use Python 3.9 or newer, the
`cryptography` package (41 or newer), and OpenSSH client 8.5 or newer.
Run the client as the OS user who will use it. Replace `gateway.example.org`
with your HTTPS gateway. Its TLS certificate must be trusted by Python.

```sh
python -m pip install "cryptography>=41"
python baogate.py --server https://gateway.example.org join
```

Without an address this requests outbound client access only. The same
applies when a site launcher first calls `join` on your behalf during `go`.
Neither path installs SSH trust or starts an SSH server. Windows supports
client enrollment only. For a new Linux machine that may need to receive
connections later, use [full Linux enrollment](#enroll-an-existing-linux-ssh-login)
from the start.

The approver should compare the displayed device fingerprint and, for targets,
the SSH host fingerprint out of band before granting access. The client waits
up to 300 seconds. Run `join` again
to resume, or use `--wait 0` to submit and return. Pending enrollment exits
with code 2. `init` is an alias for `join`. Pass `--name laptop` if the
hostname is unsuitable. Names start with a lowercase letter and may include
digits or hyphens, up to 40 characters. The global `--server` option precedes
the subcommand. Alternatively set `BAOGATE_URL`. The first join saves the URL
and identity. Changing either requires a separate enrollment.
Unexpected gateway responses show the HTTP status without the response
body. Check the gateway and use `status` or explicitly retry `join` as
appropriate. A failed request is never replayed automatically.

```sh
python baogate.py status
python baogate.py list
python baogate.py doctor build-host
python baogate.py go build-host
python baogate.py go build-host uname -a
python baogate.py doctor DevUser@build-host
python baogate.py go DevUser@build-host uname -a
```

Use a target name or one of its aliases. A bare name selects the granted
default login. For an additional account, specify `user@target` exactly as
shown by `list`. If there is no default grant, a bare name is rejected.
`doctor` checks the reported login and numeric UID. Root must have UID 0.
Ordinary accounts may have additional groups. Dedicated legacy accounts
also undergo a strict group check.

Each connection obtains a short SSH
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

Pausing a device stops new certificates and preserves its grants. Grants
explicitly removed while paused stay removed after resuming. Revoking a
device deletes its grants. Neither action terminates an existing session
or removes a local trust entry.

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

Approval leaves the imported host's role unchanged. A `target` or `off`
device still cannot initiate connections. Check `status` and have an
administrator enable `client` or `both` and grant specific targets.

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

## Enroll an existing Linux SSH login

Use trusted local root access and an existing login with a working shell,
the standard Ed25519 host key, and an existing `~/.ssh/authorized_keys`.
The effective `AuthorizedKeysFile` for this login must include
`.ssh/authorized_keys` or `%h/.ssh/authorized_keys`. The standard per-user
`authorized_keys2` fallback may also be present. The installer leaves it
untouched and rejects fixed absolute paths and other custom locations.

If the file is missing, first verify the intended user's home and SSH
directory. Run these commands **as the intended login** to create an empty
file. The exclusive create fails if a file already exists. Never truncate or
replace existing login keys.

```sh
umask 077
mkdir -p "$HOME/.ssh"
python3 -c 'from pathlib import Path; (Path.home() / ".ssh/authorized_keys").touch(mode=0o600, exist_ok=False)'
```

Keep a separate management connection open until you have tested the new
route. Replace the example IP with one reachable by the clients.

```sh
sudo -H python3 baogate.py --server https://gateway.example.org join --address 192.0.2.10 --name build-host
```

Providing `--address` registers both a device identity and a Linux SSH
endpoint. The initial role defaults to `target`. Add `--mode both` for both
directions or `--mode client` for outbound access only at first. All three
choices install SSH trust after approval. The administrator can change the
role later without re-enrollment. Grants and the current role control issuance.

This procedure runs under root and keeps its device identity in root's
private directory. An existing outbound-only user enrollment cannot gain
SSH capability by switching OS users or adding an address on retry. Keep
its original identity and never copy its private state into root's home.

With sudo, the default login is the original operator verified using
`SUDO_USER` and `SUDO_UID`. Running directly as root selects `root`.
Use `--user DevUser` to choose another existing account. The login name is
case-sensitive. Root access gives a client full control of the machine.
Review the account and both fingerprints before approval.

Run `sudo -H python3 baogate.py join` again to resume an interrupted
enrollment. The client verifies the approved user, local UID, home,
host key and certificate authority. It runs `sshd -t` and checks effective
settings with `sshd -T -C` in representative IPv4 and IPv6 contexts.
Review other address-specific rules separately. Unsupported paths, unsafe
permissions or account changes stop installation.

The installer writes a private backup in root's `~/.baogate` directory and
adds one restricted CA line for this device's exact principal. Existing
SSH entries, the account, its groups, and sshd configuration remain in place.
The certificate restrictions limit SSH features. The shell retains the
selected account's operating-system privileges.

Run `doctor` from an authorized client to verify login. For removal, revoke
the grants on the server and end existing sessions. Then run
`sudo -H python3 baogate.py remove-target` on the target. This removes
only the exact managed line for an existing account. Other SSH entries and
the account remain. Server revocation does not terminate running sessions
or invalidate already issued certificates.

Old enrollments that created a dedicated `baogate` user retain their
original installation and removal behavior, including removal of that
dedicated account. Review the enrollment before removing a legacy target.
