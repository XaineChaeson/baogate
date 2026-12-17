# Security model

BaoGate is for a private network with trusted infrastructure operators. Only expose the HTTPS gateway to approved networks. Use a stable DNS name, verify certificates on every client and keep system clocks synchronized. Protect the host, the container network, DNS and the software update path.

## Who can do what

- An administrator can approve, reject or revoke devices and change the targets that each client may reach. Review the physical device fingerprint out of band. A submitted hostname, platform, address or reported enrollment state is a claim from the requester. A target's installation receipt is self-reported. Confirm actual SSH reachability and identity separately.
- In OpenBao OIDC mode, reserve a dedicated public PKCE client and assign a single administrator entity. The callback verifies the signing key, issuer, audience, subject, expiry and nonce. The app stores a separate 30-minute session. Signing out of BaoGate leaves the OpenBao session independent. Removing an assignment does not invalidate a live dashboard session. Close sessions explicitly on shared machines.
- A registered client proves possession of its local key for each action. Software running as that OS user can request signatures even with hardware-backed storage. Protect the whole user account. A copied Unix key can impersonate a client. Treat a missing workstation as a compromised device.
- The target installer runs as root and adds a restricted CA entry to one existing account. Direct root enrollment selects root by default. A sudo invocation selects its verified original user unless the operator specifies another login. Check the actual account, groups, sudo policy and file access before approval. A root shell gives full control. SSH feature restrictions leave the account's local privileges intact.
- Every additional login requires its own principal and explicit client grants. Check effective sshd settings for every relevant source address. Keep each principal in the intended user's private authorization file. A shared file, shared home or unrestricted global CA configuration can let another account accept the same certificate. The dashboard cannot verify a manually installed entry. Test the resulting login from an authorized client and check removal on the target separately.
- The broker enforces the device-to-target grant matrix. Its JWT signing key and database are privileged assets. A compromised broker can request certificates for the principals within its OpenBao ACL. OpenBao guards the signing role and CA, while BaoGate decides which client may use each grant. Keep the OpenBao controller, installer credentials and recovery shares outside the broker.
- Use TLS to OpenBao. The adapter also supports a same-host private Docker endpoint at `http://openbao:8200` for sites with an explicitly trusted internal transport. Traffic on that link is plaintext. Do not use it on shared or untrusted networks. The packaged standalone configuration uses TLS.

## Incident response

Before bulk changes, verify both directions and the local account shown on each target. Inspect the removal list when replacing a scope or disabling a direction. Each preview expires in five minutes and is bound to the authenticated session, submitted operation and directory snapshot. Keep imported host attachments in a separate batch. Compare both fingerprints for every request through a trusted channel, since someone else could copy a public SSH host key.

Pausing blocks new issuance and keeps the access lists. Resume uses the remaining grants and never restores a deleted grant from a snapshot. Revoke lost devices. Installing the SSH capability on a client-mode device adds trust locally even while the gateway blocks incoming grants. Check the approved account and host fingerprint before installation.

Revoke a lost device or remove its grants in the dashboard. Check recent issuance events and the independent OpenBao audit trail. Revocation stops future requests through BaoGate. A previously issued SSH certificate remains valid until its short expiry. Disconnect live sessions at the affected hosts if necessary. Disable independent credentials and legacy access paths separately.

For suspected broker compromise, stop gateway and broker, remove the dedicated signing policy and JWT role through an independent OpenBao administrator, then investigate issued certificates and active shells. Rebuild from a trusted source, rotate the broker identity, reconcile device revocations and test recovery before resuming. Preserve audit evidence. Never initialize an existing OpenBao store again.

Back up the database, deployment state and signing material securely. Test restoration in isolation. Disable request query logging on the OIDC callback, avoid logging headers or bodies, and protect backups of session state. The built-in event log resides on the broker and can be altered by a host administrator.

## Reporting

Report security issues privately to the maintainers. Include versions, affected features and a minimal synthetic example. Keep real credentials, device records, host addresses and operational logs out of public issues.
