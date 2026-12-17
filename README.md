# BaoGate

Approve a device once, choose the Linux hosts it can reach, then use short-lived SSH certificates issued by OpenBao. BaoGate runs on a private network. The dashboard is in Simplified Chinese.

管理员可以通过现有 OpenBao 账号登录设备后台。核对新设备指纹，选择允许访问的主机，批准一次即可。此后每次 SSH 连接会自动申请一张有效期约五分钟的证书。管理后台登录和设备访问权限各自独立。

## Start a site

The [Linux deployment guide](docs/standalone.md) covers a new OpenBao 2.7.3 instance with integrated storage and a site connecting to an existing HTTPS OpenBao. A Compose project runs the gateway, approval service and optional OpenBao server on one host. Keep site files, identity keys and recovery material outside the checkout.

- **Existing OpenBao** can provide [single sign-on](docs/oidc.md) using authorization code flow with PKCE. An assigned administrator can sign in from any trusted browser that can reach the gateway. No administrator device enrollment is required.
- **Standalone sites** can register a single administrator passkey. The initial code expires after four hours. See [offline passkey recovery](docs/recovery.md) for loss of that authenticator.

This is an early single-site implementation. Test with noncritical hosts first. Keep an independent recovery path. Review the [trust boundaries](SECURITY.md) before deploying.

## Connect two machines

Install Python, cryptography and OpenSSH as described in the [client guide](client/README.md). Use a private address that the client can reach, and replace the example DNS name. A mesh VPN can provide connectivity. BaoGate does not relay SSH traffic.

On the client, as the local user who will initiate SSH sessions, run

```sh
python3 client/baogate.py --server https://gate.example.org join --name laptop
```

Approve the client in the dashboard. On the new Linux server, review the [SSH login requirements](client/README.md#enroll-an-existing-linux-ssh-login) and run the installer from the intended login

```sh
sudo -H python3 client/baogate.py --server https://gate.example.org join --name build-host --mode target --address 192.0.2.10
```

The installer defaults to the verified original sudo user. Direct root enrollment selects `root`, which gives clients full control. Use `--user` to select another existing login. Check the login and both fingerprints before granting the laptop access. Leave the target process running through approval or run `sudo -H python3 client/baogate.py join` again locally. The target becomes available after the installer reports success. On the laptop, run

```sh
python3 client/baogate.py list
python3 client/baogate.py doctor build-host
python3 client/baogate.py go build-host uname -a
```

A grant is directional. Approving a target does not confer any outbound permissions. Revocation stops new issuance through this gateway. Existing certificates and open sessions need separate handling.

## Multiple logins on one machine

Enroll a target once. A device grant covers its default login. In the dashboard, open the device and choose **登录账号 → 添加账号** to add an existing system user. Each additional login starts with no grants and has its own certificate principal.

1. On the target, verify that the intended account has an independent home and an SSH authorization file used only for that user. Append the complete trust line from the dashboard to that file. Keep all other entries intact.
2. In the account details, select which clients can use it. Confirm the access list and test from an authorized client with `python3 client/baogate.py doctor deploy@build-host`. Substitute the actual username and target.
3. Use `go deploy@build-host` to choose that account. A client with only an additional grant must specify the login explicitly. A bare host name always requires the default grant.

When removing a login, save its exact trust line, revoke it in the dashboard and remove that line on the target. The local account remains. On the initiating side, each OS user keeps a separate device identity and requires separate approval.

## Manage a fleet

Select up to 100 devices in the dashboard. Review fingerprints before approving a group of requests. For active devices, choose who they can reach or who can reach them. Add keeps existing permissions, remove subtracts selected pairs, and replace sets the complete scope for active peers. Review the exact additions and removals, including the receiving SSH account, before confirming. The server commits the entire batch in one SQLite transaction. A changed directory, expired confirmation or failed operation requires a new preview. Each batch may change up to 5,000 directed grants.

An active device can initiate, receive, do both or pause. Disabling a direction removes all grants in that direction, including additional accounts and grants awaiting installation. Re-enabling that direction starts with no restored permissions. Batch access edits apply to default logins. Scope replacement leaves in-progress installations and additional login grants alone.

Initiating requires a registered device key. Receiving requires a verified SSH target with local trust. An imported Linux target can [request an initiating identity](client/README.md#request-client-access-from-an-imported-linux-target) without replacing its host record. Review this request individually. A public host key alone cannot prove possession of a machine. Use the current client on devices whose roles change.

## How a connection works

1. The device signs a single-use challenge and the requested operation. Windows prefers a TPM key. Other supported systems can use a local Ed25519 identity.
2. The gateway checks the device and the selected target in SQLite. It authenticates to OpenBao with a signed JWT and a restricted, source-bound role. It requests a certificate for a fresh client public key, then revokes its signing session.
3. The client verifies the certificate, principal and CA. It connects directly to the pinned SSH host using the ephemeral key. The selected login retains its existing operating-system privileges.

## Development

Run tests in an isolated Python 3.12 environment from the repository root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests
python -I deploy/test_site.py
```

For real loopback TLS, SSH signing and OIDC tests, set `BAOGATE_TEST_BAO` to a trusted OpenBao 2.7.3 executable before running the suite. The harness starts an ephemeral instance with generated test identities. Some checks are platform-specific. Separately verify the deployed gateway, browser login, client enrollment, target installation, direct SSH and revocation.

## License

BaoGate source is available under the [MIT License](LICENSE). Dependencies and container images have their own licenses.
