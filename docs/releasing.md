# Release process

For maintainers. The [changelog](../CHANGELOG.md) holds the release notes.

## Release gates

Never replace an existing public tag. The v0.3.0a1 tag is lightweight and
unsigned, so treat that release as mutable. Before each publication record the reviewed commit, verify a signed annotated tag
against an authorized release key and check that it resolves to that exact
commit. Enable release immutability before publishing. Attach all required
artifacts to the draft first. After verifying and pushing the signed tag,
run `gh workflow run package.yml --ref "$tag"`. Verify the resulting
[package and attestation](packages.md#verify-and-install) against the tag
and reviewed commit before attaching the ZIP to the draft. Verify the manifest attestation and downloaded
assets independently after publication. If any gate is unavailable, keep the
candidate private and document the outstanding step.

This alpha requires schema 40. Rehearse the [upgrade procedure](upgrade.md#upgrade-an-existing-pilot) with
writers stopped, verify organization lifecycle settings and restrict
archive capacity before enrolling additional devices. Check the client
installation for the optional shell parser before requiring it in policy.
A client without a working parser blocks every shell command outside
observation. [Check affected devices first](policy.md#connect-a-shell-parser).

## Acceptance matrix

| Boundary | Reproducible check | Outstanding evidence |
| --- | --- | --- |
| Upgrade | [Tagged source to schema 40](upgrade.md#rehearse-the-public-alpha-upgrade), repeat migration and restore | Site backup custody and recovery objectives |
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
