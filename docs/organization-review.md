# Require two signatures for organization policies

The database operator can require two distinct registered Ed25519 keys
for every replacement of the organization deny list, including a release
of all denials. This setting is independent of team review. The default
is direct publication. The runtime API has no baseline write grant.

Use [schema 40](upgrade.md#upgrade-an-existing-pilot) and matching CLI
versions. Reapply [runtime grants](../examples/runtime-grants.sql)
with the same options as before to keep the new approval records outside
the API login's read access.
Use the server extra for all commands below.

## Enroll reviewers

Each reviewer generates a dedicated key locally in a private directory.
Use a different key from the API snapshot signer. Share only the printed
public key and verify its owner through an independent channel.

```sh
gjallarhorn control keygen --key "$state/review.key"
```

As the operator, check `control inventory --org pilot` for the latest
`baseline_settings` generation. An empty history means generation zero.
Register the full roster of 2–32 unique names and keys. Substitute the
verified public keys for the shell variables.

```sh
gjallarhorn control baseline-review --org pilot --expected-generation 0 \
  --reviewer "alex=$alex_public" --reviewer "sam=$sam_public"
```

Give each reviewer a separate read-only PostgreSQL login. The example
[review grants](../examples/baseline-review-grants.sql) require a dedicated
database. They expose policy text for **all organizations** in the database
and exclude audit events and credentials. Use only with logins that have
no inherited privileges. Apply the script once per login using psql
with `-v review_role=LOGIN` as the owner. Repeat it for existing review
logins after an upgrade. After the service split they need row policies. Never share the owner connection.

## Review and sign independently

Every participant uses their own `GJALLARHORN_DATABASE_URL` for the same
host, port and database name. Review the proposed file and the current
rules, then inspect the [impact preview](team-operations.md#organization-wide-denials). Include both
live team revisions during a canary. Check all newly allowed actions.

```sh
gjallarhorn control baseline-plan --org pilot --policy examples/organization.toml
```

Each reviewer sets `$reviewed_plan` from their own preview and signs on
their own workstation. The command repeats the preview and requires a
matching registered key. It creates a new private file.

```sh
gjallarhorn control baseline-sign --org pilot --policy examples/organization.toml \
  --plan "$reviewed_plan" --key "$state/review.key" --output "$state/approval.json"
```

Send the approval file to the operator via an approved transfer channel.
Each file contains the reviewer name, plan digest, issue time and signature.
Keep private keys on the reviewers' workstations. The operator repeats the
preview, compares the digest and uses both files.

```sh
gjallarhorn control baseline-plan --org pilot --policy examples/organization.toml \
  --apply "$reviewed_plan" --approval "$state/alex.json" --approval "$state/sam.json"
gjallarhorn control inventory --org pilot
```

## Handle changes and recovery

- The final transaction locks publication and recomputes the digest. It
  covers the database target, organization, exact candidate, prior baseline,
  live team policies and reviewer configuration. A changed input requires
  a fresh plan and signatures. The direct `control baseline` command fails
  while review is enabled.
- Signatures expire after 24 hours. Synchronize reviewer and operator
  clocks. Issue times over 30 seconds in the future are rejected.
  Replace the full roster with the current expected setting generation
  to remove a key or invalidate outstanding approvals. Reapplying the
  same roster also advances that generation.
- Inventory includes setting history, database login, UTC timestamps,
  policy hashes and the approval records. Reconcile this history after
  restore. A publication predating schema 12 has no recorded publisher.
  Restoring an old database can also restore old grants and settings.
- A trusted owner can return to direct publication using
  `control baseline-review --org pilot --expected-generation N --direct`.
  Record the reason independently and restrict access to this role.

Two signatures establish control of two registered keys. They cannot
establish who held the keys, prove the quality of the review or protect
against an owner changing database contents. The trusted operator CLI
checks signatures. PostgreSQL records the decisions. The
[tests](../tests/managed/test_approvals.py) exercise separate keys, scoped
database permissions, modified approvals and stale plans with synthetic data.
