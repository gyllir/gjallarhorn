# Privacy review worksheets

Copy these templates into the organization's restricted workspace. Replace
bracketed entries, remove disabled flows and attach evidence for the
actual deployment. Record owner, date, build, scope, decision and next
review. Review again when roles, provider routes or data purposes change.

Use the [field inventory](privacy.md) with the actual configuration.
The organization and its advisers determine applicable law, necessity
and appropriate safeguards. These examples cannot establish compliance.

## Processing record

Prepare a separate entry for each purpose, such as preventive controls,
policy improvement or investigation. Use the applicable sections of
[GDPR Article 30](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/).

| Record | Complete before rollout |
| --- | --- |
| Responsibility | [Controller, joint controllers, representative, DPO and contacts] |
| Scope | [Activity ID, systems, locations, business owner, users and other affected people] |
| Necessity | [Specific purpose, lawful basis, applicable agreement, less intrusive options considered] |
| Inputs | [Enabled field groups, sources, inferred data, incidental third-party data] |
| Recipients | [Internal roles, processors, subprocessors, countries, transfers and safeguards] |
| Lifecycle | [Deadlines and triggers per store, holds, backup expiry, deletion verification] |
| Protection | [Measures below, test evidence, residual risks, acceptance and review date] |

If acting as a processor, document each controller, contact details,
categories of processing on its behalf, transfers and security measures
in the relevant processor record. Record instructions and escalation paths.

## Impact assessment

Document the screening decision and rationale with the privacy officer.
Consult [GDPR Articles 35 and 36](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/)
and local requirements before deployment. Describe scale, frequency,
affected groups, power imbalance, purposes, expected benefit and alternatives.
Record input from affected people or their representatives where applicable.

| Potential harm | Control to test | Evidence to collect |
| --- | --- | --- |
| Misattribution after a shared session | Personal key binding, fresh verification and case review | Rejected wrong account and disputed decision procedure |
| Indirect performance monitoring | Limit purposes, roles and output dimensions | Negative access tests and small-group suppression |
| Secrets sent to a model | Restrict disclosure and all alternate routes | Synthetic request captured at each permitted destination |
| Incorrect conclusion about execution | Reconcile with independent host evidence | Example where a confirmed action never ran |
| Recovery restores deleted information | Isolated recovery and replay of retention decisions | Reconciliation log before reopening access |
| Loss of exonerating material | Scoped hold with periodic review | Preserved case and verified release of the hold |

For each row record [likelihood, severity for individuals, existing
mitigation, remaining risk, owner, due date, decision]. Add local threats.
Document necessity and proportionality per flow. Record DPO advice,
unresolved objections and any required prior consultation. Escalate
unresolved high risks before activation.

## Technical and organizational measures

| Control owner | Acceptance evidence |
| --- | --- |
| Endpoint operations | Signed installation checks, protected key files, independent inventory and a missing-hook exercise |
| IAM | Individual grants, denied cross-team access, revocation test and measured offline window |
| Database operations | Separate service logins, verified TLS, restricted grants and rotation drill |
| Policy owner | Two-person change review, enforced veto and reviewer key lifecycle |
| CSIRT | Case authorization, separate custodians, audited disclosure and secure workspace cleanup |
| Service owner | Restore exercise, retention dry run, evidence of deletion and backup expiry |
| Privacy lead | Staff information, rights procedure, processor review and periodic access recertification |

For each control add [enabled configuration, evidence reference, last
test, gaps, remediation owner, next review]. Keep secrets out of evidence.

## Employee information template

> [Organization and contact] uses Gjallarhorn on [devices and tools] to
> [specific purposes]. Our basis for each use is [basis and relevant
> agreement]. We receive [data] from [sources]. A rule may stop your
> proposed action or ask you to confirm an exception. [Describe model
> use, information shared and consequences of declining.] A confirmed
> request does not establish that the action ran.
>
> [Roles and recipients] can access [categories] under [conditions].
> [Explain any identity lookup, external processing, international
> transfers, safeguards and how to obtain a copy.] We keep the data
> for [periods or criteria]. [Explain any required provision, consequences
> of withholding information, and any automated decisions and their effects.]
>
> Contact [support] to contest an attribution or obtain human review.
> Contact [controller and DPO] to exercise applicable rights including
> access, correction, erasure, restriction, objection and portability.
> [Describe withdrawal where consent applies.] You may contact [competent
> supervisory authority and complaint channel].

Adapt for collection from other sources and local language. Check
[GDPR Articles 12–14](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/)
before distribution. Confirm which features actually operate.

## Employee representation discussion

Bring the notice, six flow diagrams, sample screens, role matrix and
retention schedule. For German deployments assess participation with
local advisers under [section 87 BetrVG](https://www.gesetze-im-internet.de/betrvg/__87.html).
Record scope, excluded uses such as productivity ranking, incident
thresholds, who can identify a person, review of contested attribution,
access to exonerating records and how changes will be communicated.
Demonstrate the difference between routine policy signals and a specific
case lookup using synthetic records. Record [participants, applicable
agreement, unresolved concerns, decision, review trigger and end date].

## Rights requests

1. Receive through [approved channel]. Verify identity proportionately,
   record applicable deadline and assign [case owner]. Keep the request
   out of normal policy reports.
2. Resolve account and historical devices using the restricted register.
   Search by authorized scope and time across local logs, receipts,
   exports, vault, identity, providers and SIEM. Record missing coverage.
3. Review third-party information and secrets before providing a secure
   copy. Preserve the provenance of signed records. Correct mappings and
   attach a linked correction to the case where appropriate. Identify
   recipients of inaccurate information and document notifications.
4. Assess access, restriction, objection, erasure and other requests
   individually. Route holds, conflicting duties or unsupported selective
   deletion to the controller. A team-wide cutoff cannot safely erase a
   single person's history. Record implementation, remaining data and
   the reason for any refusal. Deliver the response and review options.

## Retention and recovery

Set [owner, trigger, duration, authority, hold scope, deletion method,
verification and next review] per row. There is no universal expiry.

| Store | Operator procedure and residual exposure |
| --- | --- |
| Workstations | Reconcile acknowledged delivery before clearing queues, local archives, caches and backups. Track disconnected devices until cleanup. |
| Central records | [Preview retention](audit-data.md#retire-older-server-event-payloads), drain retries, review active holds and reconcile the [vault plan](decision-vault.md). Verify retired payloads are absent. Scope, device, request ID and receipt time remain. |
| Identity and control history | Review ownership mappings, grants, revocation markers, chain anchors, votes, budgets, hold and export history separately. Preserve replay protection. Document unsupported purge paths. |
| Evidence copies | Assign a custodian to every decrypted file, case export, download and ticket. Record hold reason, scope, authority, renewal date and release. Resume ordinary cleanup on release. |
| External systems | Obtain evidence for model providers, proxy logs, collector files, indexes and downstream alerts. Verify expiry with a synthetic record. |
| Backups | Document expiry and access restrictions for immutable copies. [Restore in isolation](recovery.md), reconcile subsequent holds, removals and revoked identities before reconnecting. |

Record the cutoff, plan identifiers, operator, time, affected counts,
residual stores and follow-up date. Avoid copying raw commands into
the cleanup record. Check one eligible and one held case after every drill.
