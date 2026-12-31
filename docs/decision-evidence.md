# Reconstruct a reviewer's decision

This optional pilot feature archives the terminal explanation, summary,
challenge and separate signed answers for one review. An encrypted archive
can include **complete commands, paths, tool arguments, model text, employee
data and secrets**. Start with synthetic input only. Restrict key custody
and agree on purpose, deletion and access before using it with people.
[Review the governance questions](governance.md).

## Configure the reviewer

Use the managed installation and a trusted [reviewer](guardrails.md).
Two custodians each generate a separate X25519 key in their own protected
environment using `gjallarhorn control incident-keygen --key "$private"`.
Use dedicated keys. Custodian one also creates a dedicated Ed25519 release
signing key with `gjallarhorn control keygen --key "$release_key"`. Provision
its public key to the investigator over an independent channel.

Create an absolute directory owned by the hook user with mode 0700,
outside the agent workspace. Append this table to the existing device
configuration. Only public encryption keys belong on the client.

```toml
[reviewer.archive]
directory = "/private/decisions"
first = "<first public key in hex>"
second = "<second public key in hex>"
```

Upgrade the reviewer and hook together. The hook requests a signed record
and verifies it before returning a confirmation. It writes one private
file per completed response, syncs the file and directory and checks the
deadline. Missing steps, an old reviewer, a write failure or invalid
signatures block the exception. One record holds up to 2 MiB. The hook blocks an
action close to or above this size before it asks the reviewer. A decline on step two preserves step one.
Timeout or disconnect can leave no completed transcript. A subsequent
policy change, audit error or host veto can still stop the action.

The ordinary confirmation receipt retains the challenge digest. It does
not carry the transcript to the platform, SIEM or API. The sealed file
stays local until explicitly [deposited in the central vault](decision-vault.md).
Arrange independent collection and reconcile coverage before relying on it. Protect configuration from changes by the agent. A local
administrator can delete files or disable future capture.

## Investigate one exception

Use a verified receipt to select the challenge digest and check the
reviewer key against an independent historical register. Record the case
and purpose in the incident system. Use opaque labels without personal
data. Transfer only the matching sealed file to custodian one.

```sh
gjallarhorn control decision-release --case C42 --purpose incident \
  --challenge "$digest" --reviewer "$reviewer_public" \
  --input "$digest.sealed" --key "$first_private" --release-key "$release_key" \
  --minutes 15 --access-log "$first_log" --output grant.json
```

Send the private grant to the second custodian. Keep all files in trusted
directories. Use a new output file and the independently pinned release key.

```sh
gjallarhorn control decision-open --case C42 --purpose incident \
  --challenge "$digest" --reviewer "$reviewer_public" \
  --input grant.json --key "$second_private" --release-public "$release_public" \
  --access-log "$second_log" --output decision.json
```

Both commands record requests and authorizations before writing output.
Archive the logs independently. Opening verifies the case, purpose, time
window, challenge, reviewer signature and each linked decision step.
Compare the final signature with the original receipt. Treat decision.json
as plaintext evidence. Restrict copies and remove them under your retention
policy. The expiry check is a CLI control. It cannot revoke material already
released to a key holder or prevent use of an independent decryption tool.

## Interpret with care

The signed steps cover the explanation, warning, prompt, answer outcome
and local timestamp. Each includes the challenge digest and the previous
step's digest. The challenge includes the proposed action and the reported
local UID. The optional HTML preview flag records use of preview mode.
It does not establish that a browser displayed it. The system cannot prove
who held a key, that the person understood the text, or whether the action
ran. Correlate with independently managed identity, policy and execution
records. A local clock is not an independent time authority.

## Verify an account mapping and prepare a private report

A separate registrar verifies account ownership and reviewer key custody
outside Gjallarhorn. The registrar signs a private JSON record covering
one device, UID, account, reviewer key and validity interval. This is a
historical assertion by that registrar. It is not a fresh SSO login or
a guarantee of who was at the keyboard. Use UTC timestamps and a unique,
opaque reviewer ID in the identity register.

```json
{
  "organization": "demo", "team": "Payments", "device": "workstation",
  "uid": 1001, "account": "synthetic-user",
  "reviewer": "<reviewer's Ed25519 public key in hex>",
  "from": "2026-01-01T00:00:00+00:00", "until": "2027-01-01T00:00:00+00:00"
}
```

Generate a dedicated registrar key with `control keygen`. Protect both
mapping files as plaintext. Only provide the signed mapping to authorized
investigators for a specific case. Keep the registrar separate from the
release signer and reviewer.

```sh
gjallarhorn control reviewer-enroll --key "$registrar_key" \
  --input mapping.json --output enrollment.json
```

The investigator needs one complete JSON receipt from an independently
verified team audit export. Use a single private file containing the
matching line. Keep the original export with its provenance. Reconcile
the reported device, reviewer key and receipt before running the check.

```sh
gjallarhorn control decision-report --case C42 --purpose incident \
  --input decision.json --receipt receipt.json --reviewer "$reviewer_public" \
  --grant grant.json --release-public "$release_public" \
  --binding enrollment.json --registrar "$registrar_public" --output case.html
```

The verifier checks the historical grant, receipt, reviewer signatures
and supplied enrollment. The reported attempt and every answer must fall
inside the enrollment period. Omit both enrollment flags to leave the
account unverified. A report can be generated after the disclosure window
because the investigator already has plaintext. This offline operation
cannot check revocation, key compromise or the original opening time.

The HTML omits the action by default. Pass `--include-action` only if the
investigator needs it. The explanation itself can contain sensitive text.
The report is an unsigned derivative. Retain the source documents to
repeat verification. The host response and receipt time are reported
metadata. A reviewer signature alone cannot establish their provenance.

For a sample, add `--report /absolute/new/path/case.html` to the
[browser exercise](accountability.md#try-both-roles-in-a-browser).
The synthetic report persists when the demo exits. Demo private keys
and underlying records are disposable.

## Correlate an independent host observation

Without a host receipt the report states that execution is unknown. An
integrator with a trusted host observer can add `--host-receipt observation.json`
and `--host-public "$observer_public"` to `decision-report`. Pin an
independent Ed25519 verification key. Keep the private key outside the hook,
agent workspace, reviewer and custody environments.

The UTF-8 envelope has exactly two fields, `observation` and a hex-encoded
`signature`. The observation contains the following fields.

| Field | Source |
| --- | --- |
| organization, team, device, request_id, kind | Trusted scope and correlation ID of the proposed action |
| action_sha256 | Lowercase SHA-256 of the action reconstructed from the independent observation using the same normalized fields as the reviewer, including working directory where available |
| observed_at | ISO 8601 timestamp with timezone from the host |
| state | `started`, `prevented` or `exited` |
| exit_code | Signed 32-bit process status for `exited`, otherwise JSON null |

Sign the bytes `gjallarhorn:execution:v1` followed by one zero byte and
`gjallarhorn.bundle.encoded(observation)`. The action fingerprint uses
the same sorted, compact JSON encoding. Do not copy the proposed action
into an execution report. If the observed action cannot be reconstructed
or reliably correlated, leave the observation absent.

Invalid signatures, another request or another device stop report creation.
A different action fingerprint, execution following a block or an earlier
host timestamp appears as a discrepancy. Clock skew is possible. Exit status
alone never establishes the effect on a system. The observer remains an
external trust boundary. The included test uses a fixed local working
directory query. The shipping hook adapters do not issue host receipts.
