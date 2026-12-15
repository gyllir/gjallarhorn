# Federated approval pilot

Use only with an identity service that can attest a fresh factor for
the exact transaction. A successful browser login alone cannot authorize
an exception. The bundled verifier accepts a specific **custom issuer
contract**. The tests use signed fixtures. Stock Keycloak, Entra ID,
Authenticator push and AD membership are not evidence of this contract.

## Trust boundaries

1. After explicit terminal approval, the reviewer derives a nonce from
   its key, signed decision and challenge. That challenge covers the
   action, one-time randomness, explanation and deadline.
2. A dedicated native OIDC client uses a loopback callback, authorization
   code, PKCE S256, state, issuer validation, prompt login and maximum
   age zero. Only the opaque commitment goes to the issuer.
3. An isolated verifier receives the ID token, commitment and reviewer
   public key over HTTPS. It checks issuer signature, exact audience,
   subject mapping, nonce, authentication strength and freshness. It
   signs the reviewer key and commitment. The hook and intake verify the
   proof. The event retains the proof, never the ID token.
4. A timeout, mismatch or missing proof leaves the exception blocked.
   A previously issued proof remains verifiable for the same statement.
   Do not interpret that as authorization for a new action.

## Configure an issuer

Use a distinct client and a single issuer with same-origin HTTPS token
and authorization endpoints. Require the exact issuer in the callback
and register only the chosen loopback URL, for example
`http://127.0.0.1:8769/callback`. Require signed RS256 ID tokens with
type JWT, pinned key identifier, a single audience, subject, issued and
expiration times, nonce, authentication time and the configured ACR.

The issuer must set **mfa_time** to the integral Unix time of a successful
second factor and **mfa_nonce** to the nonce that the fresh challenge
covered. Both the authentication and factor must be at most 60 seconds
old. Never implement these as static attributes, automatic copies from
the request or an inherited SSO session. A trusted authentication flow
must establish them. If this cannot be demonstrated, use native FIDO2.
Run negative tests with an existing browser session and a cancelled
challenge before rollout. The identity provider remains trusted to
enforce the method and user presence.

## Isolate the verifier

Install the server profile on a separate host. Generate a dedicated
32-byte raw Ed25519 secret in a private file owned by the service with
mode 0600. Distribute only its hex public key. Use separate signing
keys for each organization and assurance profile. Keep the mapping and
issuer public key under operator control. Example verifier TOML follows.

```toml
issuer = "https://id.example.org/realms/staff"
client_id = "gjallarhorn-approval"
key_id = "issuer-key-1"
public_key_file = "issuer-rsa.pem"
signing_key = "private.raw"
acr = "urn:staff:verified"
[subjects]
"REVIEWER_PUBLIC_KEY_HEX" = "exact-subject-for-this-client"
```

Set `GJALLARHORN_STEPUP` to the absolute configuration path. Run
`uvicorn gjallarhorn.server.stepup:create_app --factory --host 127.0.0.1 --no-access-log --no-server-header`
behind restricted TLS ingress. Permit POST /approve only, limit request
size to 32 KiB and enforce rate limits and deadlines. Disable body logs,
tracing and caching on the entire route. No database or policy signing
key belongs here. Restart the verifier on mapping or issuer key changes.
Revoke the reviewer in policy as well as removing the mapping.

## Activate a reviewer

Use `personal_review = true` and bind each reviewer independently.
In the baseline configure `deny = "mfa"` under `[confirmation]`. In
`[factors]` map that reviewer's public key to the literal prefix `ff`
followed by the 64 hex digits of the verifier public key. An existing
native key can also meet the mfa level. A stronger `fido2` requirement
still requires the native path, including exceptional review of unparsed
commands. Use separate reviewer credentials for different methods.

Pass this protected TOML file to the reviewer using `--factor`. Allow
60 seconds for the whole interaction. Check the host timeout too.

```toml
issuer = "https://id.example.org/realms/staff"
authorize = "https://id.example.org/realms/staff/protocol/openid-connect/auth"
token = "https://id.example.org/realms/staff/protocol/openid-connect/token"
client_id = "gjallarhorn-approval"
port = 8769
acr = "urn:staff:verified"
broker = "https://approvals.example.org/approve"
broker_key = "VERIFIER_PUBLIC_KEY_HEX"
```

Use a dedicated test organization. Validate the challenge, identity,
factor, cancellation, routing, revocation and failure behavior with the
actual identity service. Keep the native path available through a
separate approved configuration during the pilot.

Stage the verifier configuration and issuer PEM as regular files in
operator-controlled directories owned by root or the verifier account.
Neither the files nor their containing directories may be writable by
group or others. Use a private signing key and reload the verifier after
rotation. Copy projected secrets into a protected runtime directory
before startup if the platform supplies symbolic links.

## Qualifying a directory integration

Use a test tenant and two independently provisioned people. Record only
the build, issuer profile, outcome and test time in the acceptance report.

| Source | First check | Separate factor check |
| --- | --- | --- |
| Keycloak | Follow the [realm exercise](federation.md#keycloak-profile) and remove a direct group grant. | Verify a custom issuer flow produces both fresh claims after the challenge. |
| Entra ID | Validate a tenant-specific issuer, signing key, audience and subject with the chosen adapter. | Verify whether the adapter can attest the actual transaction. Generic MFA session claims are insufficient. |
| AD through an IdP | Test directory synchronization, disabled accounts, stale groups and deprovisioning through that IdP. | Bind the issuer subject to the reviewer key. AD membership alone supplies no fresh proof. |

For each deployment repeat with an existing browser session, a second
person, an expired challenge and the issuer offline. Require rejection
without a matching fresh proof. Restore service and verify a new action
through central intake. Never put tokens or callback URLs in the report.
Only browser login and group reads have been exercised with a real
Keycloak realm. Other directory checks require the target environment.

Native FIDO2 checks the signed challenge and required authenticator flags.
Gjallarhorn does not track authenticator signature counters across assertions.
There is no counter-based clone detection. Revoke lost credentials and
reconcile pending confirmations before replacing keys.
