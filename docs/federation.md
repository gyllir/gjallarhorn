# Federated team access

This optional pilot feature lets the API validate short-lived OAuth access
tokens issued by one identity provider for one organization. It is disabled
unless the operator supplies `--federation`. Device credentials remain
separate. Existing local team credentials continue to work until revoked.

The CLI consumes a token obtained through a trusted external login tool.
It has no browser login, discovery, automatic key refresh, group mapping
or refresh token storage. Tests use a local signing fixture. Compatibility
with a particular identity provider requires a separate integration test.

## Token profile

The pilot uses a narrow subset of [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html#section-4)
and applies [JWT validation guidance](https://www.rfc-editor.org/rfc/rfc8725.html#section-3).
The operator pins the issuer's RSA public key in a local PEM file, distinct
from the Ed25519 key used for policy distribution. No network request is
made during validation.

- Require a signed JWT access token with header fields `alg`, `kid` and
  `typ` only. Require RS256, a matching key ID and `at+jwt` or
  `application/at+jwt`. ID tokens are rejected.
- Verify the exact HTTPS issuer, a single string audience, the client ID
  and a scope of `gjallarhorn:admin` or `gjallarhorn:read`. Require a nonempty
  subject and token ID. Validate issue time, expiry and any not-before time.
  The maximum lifetime is 15 minutes. Keep clocks synchronized.
- Resolve the verified issuer and subject to an active grant for the team
  in the request path and the organization in the trusted configuration.
  Ignore group, organization and role claims. Each membership is an
  independent grant. A device still belongs to exactly one team.

The effective role is the narrower of the token scope and the local
grant. An admin token with a reader grant can only read telemetry. A read
token with an admin grant has the same restriction. See the [permission
matrix](managed-pilot.md#team-permissions).

The provider must guarantee a stable, unique subject within its issuer.
Use a dedicated audience and client. A bearer token can be reused until
expiry. Removing the local grant stops new requests for that team. The
API does not query the issuer for early token revocation.

## Operator walkthrough

1. Use the [managed pilot](managed-pilot.md#run-by-hand) to create the
   organization and team. Run migrations. Copy the
   [sample configuration](../examples/federation.toml) to a trusted location.
   Set the issuer, audience, organization, client ID and key ID. Put the
   RSA public key (at least 2048 bits) in the named PEM file. Relative paths
   resolve from the configuration file.
2. From the operator shell, use a verified subject identifier and a unique
   local name. Choose `--kind reader` for telemetry or `--kind admin` for
   policy access. The local name appears in publication history. Keep identifiers
   opaque. The database stores a digest of the issuer and subject pair in
   the grant. Treat this digest and inventory exports as sensitive.

```sh
gjallarhorn control bind --federation "$state/federation.toml" --team A --kind admin --name lead-sso --subject subject-01
gjallarhorn control serve --key "$state/signer.key" --federation "$state/federation.toml"
```

3. In the client shell, supply a private regular file containing the access
   token with permissions 0600. The CLI accepts up to 16 KiB of token data.
   Use the same team commands as a local user with the corresponding role.

```sh
gjallarhorn control history --team A --token-file "$state/access.token"
```

4. Repeat `bind` with a different team to grant another membership. Revoke
   one membership with `control revoke --org pilot --team A --name lead-sso`.
   Confirm that access to the other team still works. Review existing local
   grants with `control inventory --org pilot`.
5. Coordinate issuer key changes with the provider. Replace the PEM and
   key ID together, restart the API and test with a freshly issued token.
   This pilot accepts one issuer key at a time.

## Tests

```sh
GJALLARHORN_POSTGRES_TEST=1 .venv/bin/pytest -q tests/test_federation.py tests/managed/test_access.py::test_explicit_federated_memberships
```
