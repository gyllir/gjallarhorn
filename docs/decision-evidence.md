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
signatures block the exception. A decline on step two preserves step one.
Timeout or disconnect can leave no completed transcript. A subsequent
policy change, audit error or host veto can still stop the action.

The ordinary confirmation receipt retains the challenge digest. It does
not carry the transcript to the platform, SIEM or API. The sealed file
stays local. Arrange independent collection and reconcile coverage before
relying on it. Protect configuration from changes by the agent. A local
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
