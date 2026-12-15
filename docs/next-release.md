# Development notes after 0.3.0a1

This checkout targets isolated evaluation with synthetic data. The version
identifies a development build. No signed release is implied.

## Changes since v0.2.0a1

- Managed clients can pin the service endpoint, sync before activating
  hooks, enforce a minimum version and report integrity observations.
  Missing reports alone cannot establish device availability.
- Reviewers can bind an exception to a native credential or a dedicated
  [issuer verifier](step-up.md). Organization denials remain binding.
  Unclassified and oversized actions have separate handling.
- Operators can separate database access, rehearse recovery, control
  fallback inference and limit reports. Review [data flows](privacy.md)
  before enabling optional collection or changing the model destination.

## Upgrade order

1. Rehearse on an isolated restore. Record signer fingerprints, pending
   uploads, effective grants, revocations and holds. Drain queues before
   changing reviewer keys. Check reviewer keys and count decision archives
   per team. At 10,000 archives the default limit rejects new deposits
   with HTTP 409. Adjust capacity before restarting writers.
   Retain the old binaries and a verified backup.
2. Stop writers. Follow [recovery](recovery.md#upgrade-an-existing-pilot)
   as the migration owner from schema 20 or 31 to 34. Reconcile runtime and
   reporting privileges. Check a denied cross-team read. Never grant the
   API ownership to fix missing permissions.
3. Start the central service first. Verify TLS, readiness and an authenticated
   request. Enroll a pilot device and sync before generating hooks using
   the [workstation instructions](install.md). Verify both decisions and
   receipt delivery. Stage the minimum version last. Older clients without
   a version header can lose access to assignment updates.
4. On failure stop new writes, preserve post-backup records separately,
   restore the matching database and binaries and reconcile decisions,
   holds and revocations before resuming. Never edit schema history.

## Acceptance matrix

| Boundary | Reproducible check | Outstanding evidence |
| --- | --- | --- |
| Upgrade | [Tagged source to schema 34](recovery.md), repeat migration and restore | Site backup custody and recovery objectives |
| Enrollment | [Browser and overlapping teams](performance.md), membership revocation | Target directory, endpoint distribution and device retirement |
| Human exception | [Signed fixtures](../tests/test_stepup.py) and [outage through intake](../tests/managed/test_guardrails.py) | Physical authenticator or fresh claims from the intended issuer |
| Incident handling | [Two custodians](../tests/managed/test_incident.py), [separate database grants](../tests/managed/test_database.py) | Operator separation, case policy and retention approval |
| Monitoring | [Wazuh exercise](../scripts/check-wazuh.sh) and TLS test receiver for Splunk | Customer correlation, alert routing and production receiver |
| Load | [Measured workload](performance.md) | Representative hardware, concurrency and model spend |
| Distribution | [Package verification](packages.md) and three installation profiles | Authorized release, signature and offline verification |

Keep the pilot restricted until the applicable gates have evidence.
For every exception retain what was presented, the required factor and
the decision under the configured retention policy. Establish execution
separately using host evidence.

## Release gates after v0.3.0a1

The published v0.3.0a1 tag is lightweight. Treat that release as mutable.
Do not replace an existing public tag to add a signature. Before the next
publication record the reviewed commit, verify a signed annotated tag
against an authorized release key and check that it resolves to that exact
commit. Enable release immutability before publishing. Attach all required
artifacts to the draft first. Verify the manifest attestation and downloaded
assets independently after publication. If any gate is unavailable, keep the
candidate private and document the outstanding step.

Current development builds require schema 34. Rehearse the upgrade with
writers stopped, verify organization lifecycle settings and restrict
archive capacity before enrolling additional devices. Check the client
installation for the optional shell parser before requiring it in policy.
