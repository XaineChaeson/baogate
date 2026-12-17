# Use an existing OpenBao account for administrator login

Choose this option after `gate provision --apply` and before the first `gate up` in the [standalone deployment](standalone.md). It is available only for an existing, operator-controlled HTTPS OpenBao. A fresh bundled OpenBao uses BaoGate's local passkey mode.

The browser signs in on OpenBao's own origin. BaoGate uses the authorization code flow with PKCE S256, a public client, state and a nonce. A valid ID token must identify the one configured entity. BaoGate keeps a separate 30-minute management session. SSH issuance still uses the restricted broker JWT role. Device enrollment and signing use their own keys.

## Check the prerequisites

- Keep a separate, tested OpenBao recovery path. Select a durable administrator account. Never assign the temporary issuer installer, a root token or the broker identity. Check all authentication aliases linked to the selected entity. Any method resolving to that entity can qualify for login.
- Use OpenBao 2.7.3 with the UI enabled and the root namespace. Both the administrator's browser and the BaoGate container must reach the same HTTPS OpenBao origin. Verify its certificate chain. Set the origin to the exact `--bao-url` supplied to `gate init-site`, including any nonstandard port. Use separate HTTPS origins for the gateway and OpenBao.
- Check the OpenBao [provider API](https://openbao.org/docs/api/secret/identity/oidc-provider/) and [provider guide](https://openbao.org/docs/secrets/identity/oidc-provider/). The example uses the existing `default` identity signing key with RS256. Its verification lifetime must cover 180 seconds and it must allow this client. Avoid changing a shared key to satisfy an installation check.
- Confirm the selected account can read `identity/oidc/provider/baogate/authorize`. The standard default policy permits this on the tested version. Provisioning requires separate operator privileges. The login account needs no permission to create clients or to configure SSH.
- Keep access and proxy logs free of authorization codes, callback queries, cookies, tokens and request bodies. Restrict the gateway to trusted networks. Verify clocks before issuing tokens.

## Register a single entity

These examples use the OpenBao CLI in a private, authenticated operator terminal. Replace the example origins. Use a distinct provider, assignment and client name per site. This example uses `baogate` for all three. Stop on any error.

First, use the intended administrator's own active OpenBao userpass login to confirm the login path and obtain its entity ID. Transfer only that ID to the operator if these are different accounts. Treat it as private site metadata.

```sh
bao token lookup -field=path
OWNER_ENTITY=$(bao token lookup -field=entity_id)
```

Confirm the path belongs to the intended userpass account and the entity ID is a nonempty canonical UUID. Check the identity in the OpenBao UI. Keep the same entity ID for the remaining commands.

In the authorized operator session, confirm the three names are unused. Inspect the assignment, client and provider lists. If any name is present, review its configuration separately. The OpenBao write operation can update an existing record. Never run these writes over an unverified object.

```sh
bao list identity/oidc/assignment
bao list identity/oidc/client
bao list identity/oidc/provider
bao read -field=algorithm identity/oidc/key/default
```

On 2.7.3 an empty client list can return exit status 2. Verify the result explicitly in the UI if needed. A status code alone cannot establish that a name is free. Resolve any permission, transport or endpoint error before continuing. Confirm the CLI is connected to the intended OpenBao instance. The provider's `issuer` input is the HTTPS **origin**. OpenBao appends the provider path in its responses.

```sh
OPENBAO=https://bao.example.org
GATE=https://gate.example.org
bao write identity/oidc/assignment/baogate entity_ids="${OWNER_ENTITY:?}"
bao write identity/oidc/client/baogate \
  client_type=public key=default assignments=baogate \
  redirect_uris="$GATE/api/oidc/callback" id_token_ttl=180s access_token_ttl=180s
CLIENT_ID=$(bao read -field=client_id identity/oidc/client/baogate)
bao write identity/oidc/provider/baogate issuer="$OPENBAO" allowed_client_ids="${CLIENT_ID:?}"
```

Read back the objects in OpenBao. Verify exactly one entity, no groups, one assignment, one exact redirect URI, authorization code enabled, client credentials disabled and one allowed client ID. The client is public and has no client secret. The provider needs only the standard `openid` scope. For these example origins, verify the following values in discovery.

| Field | Expected value |
| --- | --- |
| Discovery | `https://bao.example.org/v1/identity/oidc/provider/baogate/.well-known/openid-configuration` |
| Issuer | `https://bao.example.org/v1/identity/oidc/provider/baogate` |
| Authorization | `https://bao.example.org/ui/vault/identity/oidc/provider/baogate/authorize` |
| Token exchange | `https://bao.example.org/v1/identity/oidc/provider/baogate/token` |
| Signing keys | `https://bao.example.org/v1/identity/oidc/provider/baogate/.well-known/keys` |

## Import the login configuration

Prepare a new, private JSON file on the trusted deployment host. Transfer only the origin, provider name, client ID and entity ID. Use a root-owned regular file with mode 0600 outside the checkout. Never include a password, token, key, alternate back channel or client secret. The values below are illustrative.

```json
{
  "url": "https://bao.example.org",
  "provider": "baogate",
  "client_id": "replace-with-the-public-client-id",
  "subject": "12345678-1234-1234-1234-123456789abc"
}
```

From the site management terminal, using the `gate` function from [standalone setup](standalone.md), run the following commands in order.

```sh
gate configure-oidc /root/baogate-oidc.json
gate up
gate check
gate compose ps
```

The import validates the shape and HTTPS origin locally. It sets `BAOGATE_LOGIN=oidc` and a configuration digest on the application service in `compose.json`, then installs a read-only `config/oidc.json`. Run only one maintenance operation at a time. The app requires the configured file at startup. If the import stops after the Compose update, repeat it with the identical configuration before startup. A different configuration, an existing setup hash or an existing database blocks initial import.

## Verify the login

`gate check` checks broker login and revocation, the running login method, discovery URLs and RS256 signing key availability. It cannot establish that the correct person has access.

1. Open the exact gateway HTTPS origin. Confirm the OpenBao login button appears and local passkey setup is unavailable. Verify the browser navigates to the intended OpenBao domain before entering credentials. An existing OpenBao browser session may be reused.
2. Sign in as the assigned owner, verify access to the management page, then sign out of BaoGate. On a shared device also sign out of OpenBao and close the private window.
3. In a separate browser session, verify that an unassigned test account cannot reach management. Check that the broker still enforces the existing device grants. Complete the issuance and SSH checks in [standalone deployment](standalone.md#5-start-the-gateway-and-enroll-devices).

If sign-in fails, verify the public client ID, entity assignment, exact redirect URI, issuer including its provider path, reverse proxy handling, signing key and clocks. Public clients must send a PKCE challenge. The tested OpenBao version accepts S256 even when discovery omits the challenge method list. Preserve the original HTTPS origins and do not log the callback URL.

## Recovery and revocation

- Restore account access through OpenBao's independent owner recovery procedure. Preserve the original entity UUID and review its aliases. A new account with the same display name can have a different UUID and will be denied.
- To suspend access, isolate the gateway and remove the entity from the dedicated OpenBao assignment through owner controls. Confirm the change. An existing BaoGate management session can remain valid for up to 30 minutes. Keep the app offline through that period for immediate containment. Browser logout alone leaves the OpenBao session independent.
- If the broker or device keys are in doubt, suspend signing separately in OpenBao. Review grants, active SSH sessions and previous certificates. Changing administrator authentication leaves them intact.
- Before restoring files, make a complete cold backup using the [offline backup procedure](recovery.md#make-a-complete-offline-backup). Recover the verified original configuration and matching Compose file together. Reconcile revocations and expired sessions before restoring access. Avoid deleting the database, changing an entity assignment to a broad group or rotating SSH CAs to fix login.
- The deployment tool deliberately has no live account substitution or OIDC-to-passkey downgrade. The local passkey reset command refuses OIDC sites. If the entity is permanently lost, use a separately reviewed offline migration with an independent OpenBao owner. Invalidate old sessions and challenges and verify the new single-entity assignment before reopening the gateway.
