# Federated team access

This optional pilot feature lets the API validate short-lived OAuth access
tokens issued by one identity provider for one organization. It is disabled
unless the operator supplies `--federation`. Device credentials remain
separate. Existing local team credentials continue to work until revoked.

The CLI can [sign in with a browser](#browser-sign-in) or read a private
access token from an external login tool. Both paths use the same local
team grants on the API.

## MFA for individual approvals

Team API access and human approvals have separate credentials. Use the
[native security key](guardrails.md#require-a-verified-security-key-for-exceptions)
or the [experimental federated verifier](step-up.md). Existing login
sessions cannot stand in for a fresh factor. Verify issuer compatibility
before choosing the latter. See [accepting responsibility](accountability.md#accepting-responsibility-for-an-exception).

## Token profile

The default `rfc9068` profile uses a narrow subset of [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html#section-4)
and applies [JWT validation guidance](https://www.rfc-editor.org/rfc/rfc8725.html#section-3).
The operator pins the issuer's RSA public key in a local PEM file, distinct
from the Ed25519 key used for policy distribution. No network request is
made during validation.

- Require a signed JWT access token with header fields `alg`, `kid` and
  `typ` only. Require RS256, a matching key ID and `at+jwt` or
  `application/at+jwt`. The optional [Keycloak profile](#keycloak-profile)
  has separate type and client checks. ID tokens are rejected.
- Verify the exact HTTPS issuer, a single string audience, the client ID
  and a scope of `gjallarhorn:admin`, `gjallarhorn:read`, `gjallarhorn:policy`
  or `gjallarhorn:responder`. Issue either [specialist scope](accountability.md#split-policy-maintenance-from-incident-response)
  alone, without any other Gjallarhorn scope. Require a nonempty
  subject and token ID. Validate issue time, expiry and any not-before time.
  The maximum lifetime is 15 minutes. Keep clocks synchronized.
- Resolve the verified issuer and subject to an active grant for the team
  in the request path and the organization in the trusted configuration.
  Regular membership ignores group, organization and role claims. Each
  membership is an independent grant. A device has a home team and can
  receive additional policy layers.

The optional [budget group mapping](model-gateway.md) uses a separate
`gjallarhorn:budget` scope and a signed `groups` claim only at the team
budget endpoint. It grants no team membership. Use the existing approval
workflow if the issuer cannot guarantee trusted, current membership.

The effective role is the narrower of the token scope and the local
grant. An admin token with a reader grant can only read telemetry. A read
token with an admin grant has the same restriction. See the [permission
matrix](team-operations.md#team-permissions).

The provider must guarantee a stable, unique subject within its issuer.
Use a dedicated audience and client. A bearer token can be reused until
expiry. Removing the local grant stops new requests for that team. The
API does not query the issuer for early token revocation.

## Operator walkthrough

1. Use the [managed pilot](managed-pilot.md#run-by-hand) to create the
   organization and team. Run migrations. Copy the
   [sample configuration](../examples/federation.toml) to a trusted location.
   The configuration and PEM files must be regular files. Each file and
   its immediate directory must belong to root or the service account
   and disallow writes by group and others.
   Set the issuer, audience, organization, client ID and key ID. Put the
   RSA public key (at least 2048 bits) in the named PEM file. Relative paths
   resolve from the configuration file.
2. From the operator shell, use a verified subject identifier and a unique
   local name. Choose `--kind reader` for telemetry or `--kind admin` for
   policy access. The local name appears in publication history. Keep identifiers
   opaque. The database stores a digest of the issuer and subject pair in
   the grant. Treat this digest and inventory exports as sensitive.
   Stop the API from the pilot before starting it again with the federation
   settings. `--service combined` suits the pilot's owner connection. Without it
   the API expects a [separate operations login](database-roles.md#split-audit-access-across-services)
   and answers every request with 503.

```sh
gjallarhorn control bind --federation "$state/federation.toml" --team A --kind admin --name lead-sso --subject subject-01
gjallarhorn control serve --service combined --key "$state/signer.key" --federation "$state/federation.toml"
```

3. In the client shell, supply a private regular file containing the access
   token with permissions 0600. The CLI accepts up to 16 KiB of token data.
   Use the same team commands as a local user with the corresponding role.

```sh
gjallarhorn control history --url "${api:?Set the collector URL}" --team A --token-file "$state/access.token"
```

4. Repeat `bind` with a different team to grant another membership. Revoke
   one membership with `control revoke --org pilot --team A --name lead-sso`.
   Confirm that access to the other team still works. Review existing local
   grants with `control inventory --org pilot`.
## Browser sign-in

Install the `managed` or `server` extra. Obtain the public federation
configuration and the pinned issuer public keys from the operator over a
trusted channel. Verify the API address before starting. Use the same
workstation for the CLI and the browser.

For the [team console](team-console.md), keep the access token in the CLI
process. The default request is read-only. Add `--scope admin` for policy
work when entitled.

```sh
gjallarhorn control console --url "$api" --federation "$state/federation.toml" \
  --login-port 8766
```

Open the printed HTTPS address privately and sign in at the expected
issuer. The local callback is available for three minutes. Return to the
terminal for the separate console address and session code. This session
ends at the earlier of access token expiry and 15 minutes. The callback
port is separate from the console listener. For private certificate roots
use `--issuer-ca-file` for the issuer and `--ca-file` for the API.

For repeated CLI calls, choose a **new** file in a private directory.
The login command accepts `--ca-file` for the issuer.

```sh
gjallarhorn control login --federation "$state/federation.toml" \
  --port 8766 --output "$state/access.token"
gjallarhorn control memberships --url "$api" --token-file "$state/access.token"
```

The client verifies the signature, claims and requested privilege before
writing a private file. The API independently verifies the token and local
grants. A successful login can yield no team access. Keep the token and
login link out of logs, chat and shared terminals. Delete the local file
when finished. Ending the console or deleting a file leaves the issuer's
browser session and any other bearer copies intact. Log out of the
issuer separately on shared workstations.

### Issuer requirements

Register a native public client with authorization code flow and mandatory
[PKCE S256](https://www.rfc-editor.org/rfc/rfc7636.html#section-4).
Use the exact [loopback callback](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3)
`http://127.0.0.1:8766/callback` for the examples. Omitting the port option
chooses a random local port for providers supporting dynamic loopback
ports. Register the application with a dedicated API audience and
restrict its entitlements.

The CLI reads the issuer's `/.well-known/openid-configuration` under the
configured issuer path. It requires the exact issuer, HTTPS authorization
and token endpoints on that same origin without query strings, and
`authorization_response_iss_parameter_supported = true`. The client checks
[state and response issuer](https://www.rfc-editor.org/rfc/rfc9207.html)
before exchanging a code. Authorization takes place in the browser. The
CLI follows no HTTP redirects and requests only the selected API scope.
It discards any refresh and ID tokens. Use an external client if the
provider requires a different flow.

### Keycloak profile

For the specific Keycloak setup in the browser test, set
`profile = "keycloak"` on the API and client. Use an issuer such as
`https://sso.example.test/realms/trial`. Keep the client ID distinct
from the API audience. This profile requires a JWT header type of
`JWT`, signed payload type `Bearer`, and the configured client ID in
`azp`. A simultaneous `client_id` must agree. All other checks still
apply. The verifier never falls back from one profile to another.

The [disposable realm](../tests/managed/test_keycloak.py) uses a subject
mapper for `sub`, one audience mapper for the API and two optional client
scopes named `gjallarhorn:read` and `gjallarhorn:admin`. Include the
selected scope in the access token. Multiple audiences, missing subjects
or a default admin scope on a read login will fail. Group membership at
the issuer alone never creates a local team membership. Keep bindings under operator control.

## Rotate issuer keys

For a planned change with either profile, obtain and independently verify
the next RSA public key and its distinct key ID. Put the key beside the
current PEM and add both fields to the trusted TOML on each verifier.

```toml
next_key_id = "signing-2"
next_public_key_file = "issuer-next.pem"
```

1. Restart the API with both pins and update CLI copies before the issuer
   switches. The header key ID must select the exact signature key.
2. Switch signing at the issuer. Confirm that tokens from both keys work
   for the same membership. The issuer string and subject must stay stable.
3. After the last old token expires, replace the primary ID and PEM path
   with the new pair, remove both optional fields and restart the API.
   Confirm that the old key is rejected. A compromised key requires
   immediate removal instead of overlap.

The API loads at most two issuer keys at startup. It does not retrieve
keys from requests or poll a key endpoint. This process is independent
of rotating the device policy signer.

## Reproduce the Keycloak test

Use a local Docker daemon, the PostgreSQL test image, Chromium and Node
with [the locked Playwright dependency](team-console.md). The integration test uses the pinned
[Keycloak container](https://www.keycloak.org/getting-started/getting-started-docker)
for version 26.8.2 and [imports](https://www.keycloak.org/server/importExport)
a disposable realm with synthetic accounts. The image must already be
cached. Run from a checkout.

```sh
docker pull quay.io/keycloak/keycloak@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43
CHROMIUM="$(command -v chromium)" GJALLARHORN_POSTGRES_TEST=1 \
  GJALLARHORN_KEYCLOAK_TEST=1 .venv/bin/pytest -q tests/managed/test_keycloak.py
```

The browser trusts the temporary test certificate's public key for this
run. The CLI uses a temporary CA. The test checks a reader, publication,
a rejected self-approval, a second administrator's approval, device sync
and immediate local grant revocation. Synthetic issuer tests separately
cover key overlap and retirement. The test realm uses development mode.
Verify the target tenant, authentication policies, subject stability and
key rollout separately before onboarding real accounts.

## Tests

```sh
GJALLARHORN_POSTGRES_TEST=1 .venv/bin/pytest -q tests/test_federation.py tests/test_login.py tests/managed/test_access.py::test_explicit_federated_memberships
```
