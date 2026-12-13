# Triage findings

Team administrators can open **Audit → Trace → Manage finding** on a
review, denial or error. Kiro replays are excluded. In **Findings**, choose
an active team administrator as owner, set priority and record a short
rationale. Each update adds a version with the authenticated actor and UTC
time. A stale edit returns 409. Inspect the new version before retrying.
A revoked owner is marked in the queue. Assign the case to another admin.

Open, investigate, escalate or resolve a finding. Reopen a resolved one
before further work. To accept risk temporarily choose **accepted** and
set 1–720 hours. Every saved acceptance starts a fresh period. Expired
acceptances show as expired when the queue is refreshed. This is a risk
tracking decision. It grants no permissions and sends no automatic
notification. Changes to enforcement still require the policy workflow.

Select **Needs attention** to find escalations, unresolved findings with a
revoked owner, expired acceptances and critical cases without active risk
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

Persist the returned `after` cursor per organization, team and destination
only after successful delivery. Repeat until fewer than 100 versions are
returned. On failure reuse the prior cursor. Delivery is at least once
when run with retries. The sender rejects redirects and never follows a
target supplied by a console user. The built-in SIEM export remains
available separately.
