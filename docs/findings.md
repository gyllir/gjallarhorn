# Triage findings

A new finding starts from one review, denial or error. A
[responder](accountability.md#split-policy-maintenance-from-incident-response)
opens **Findings**, enters the request ID from the case, chooses **Look up request**
and then **Manage finding**. Team administrators can update existing findings in
**Findings**. They can only reach single decisions through **Audit → Trace** in a
synthetic demo that runs with `--synthetic-audit`. Kiro replays are excluded. A
responder becomes the owner. An administrator can choose any active administrator
or responder. Set priority and record a short rationale.
Each update adds a version with the authenticated actor and UTC
time. A stale edit returns 409. The console then keeps your entries and shows
them next to the newer version. Compare both and confirm this before you save
again. Nothing is retried automatically.
The queue marks a case as unassigned if its owner was revoked, or is an administrator
on a service with `--specialists-only`. Assign it to someone else.

Open, investigate, escalate or resolve a finding. Reopen a resolved one
before further work. To accept risk temporarily choose **accepted** and
set 1–720 hours. Every saved acceptance starts a fresh period. Expired
acceptances show as expired when the queue is refreshed. This is a risk
tracking decision. It grants no permissions and sends no automatic
notification. Changes to enforcement still require the policy workflow.

Select **Needs attention** to find escalations, unresolved unassigned
findings, expired acceptances and critical cases without active risk
acceptance. **Unresolved** includes current acceptances. The counts cover
the entire team queue. One case can be expired and unassigned at the same
time. Refresh to see changes. To renew an acceptance, explicitly enter a
duration and confirm the new period.

The queue and history return 50 entries per page. The queue accepts
`view=all` (default), `view=unresolved` or `view=attention`. Use the same
view on subsequent pages. The `summary` covers the latest version of
each finding before filtering or pagination. The API accepts the
returned `before` cursor. Findings reference retained receipt IDs.
Retiring audit content removes the underlying trace. The separate finding
history remains. Treat notes as permanent and keep secrets, personal data
and command text out of them.

## Check the queue from a trusted admin session

```sh
gjallarhorn control finding-status --team Platform --url "$collector" \
  --token-file "$admin_token_file" --fail-on-attention
```

The command prints only the five queue counts. `total` includes resolved
cases. `unresolved` includes ongoing risk acceptances. `attention` counts
each urgent case once even if it is both `expired` and `unassigned`.
With the flag, exit 2 indicates outstanding work. Exit 0 indicates a
successful query with no alert. Exit 1 indicates an unavailable or
invalid result, including denied access. Without the flag either valid
result returns 0.

The client reads an administrator-only page and discards individual
entries. The underlying credential still has team administrator privileges.
Keep it off shared monitoring hosts. Use the signed webhook below to
deliver updates to another system.

## Optional webhook delivery

Run this operator command from a trusted environment with database access.
Use an HTTPS receiver and a separate private file with a high-entropy
printable signing secret of at least 32 characters.

```sh
gjallarhorn control forward-findings --org pilot --team Platform \
  --endpoint https://tickets.example.invalid/hooks/gjallarhorn \
  --signing-key /private/webhook.key --after 0
```

Only saved versions generate notifications. A record includes organization,
team, serial, finding number, version, priority, state, creation and expiry.
The receiver can schedule reminders using the expiry. The signed POST
omits notes, actor, owner, device and audit payload. Verify
`X-Gjallarhorn-Signature` as `sha256=` followed by lowercase HMAC-SHA256 hex
over the exact body. Deduplicate using the Idempotency-Key header or the
organization, team and serial. Reject invalid signatures before processing.

For scheduled runs replace `--after 0` with
`--cursor-file /private/platform-webhook.cursor`. Use a private writable
directory. The sender locks this cursor, checks its organization, team
and endpoint, and advances it after each successful response. Retry with
the same file after interruption. A lost acknowledgement can cause replay.

With manual offsets, persist the returned `after` cursor per organization, team and destination
only after successful delivery. Repeat until fewer than 100 versions are
returned. On failure reuse the prior cursor. Delivery is at least once
when run with retries. The sender rejects redirects and never follows a
target supplied by a console user. The built-in SIEM export remains
available separately.
