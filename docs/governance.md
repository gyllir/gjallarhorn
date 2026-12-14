# Human oversight and employee privacy

A coding agent may propose an action in seconds. Months later a responder
may need to establish what was proposed, what the person was told and
what actually happened. Collecting every conversation forever would create
its own risks. Start by deciding which questions each role may answer.

Start with the [field inventory and six data flows](privacy.md) and complete the [deployment worksheets](privacy-review.md).

## Questions to take into a pilot review

| Concern | What the pilot can contribute | What the organization still owns |
| --- | --- | --- |
| Automation bias | A local rule can stop an action even if the agent recommends it. A reviewer can decline or inspect alternatives. | Check whether people understand the explanation, have time to assess it and can decline without pressure. |
| Accountability for an exception | A signed decision can be checked against the original verdict. A separate host record can establish whether execution followed. | Verify key custody, human identity, time sources and gaps in coverage. Preserve evidence that may exonerate someone. |
| Excessive access to employee activity | Aggregation, restricted exports and optional two-custodian encryption reduce exposure. | Approve purposes, lawful basis, access, retention and deletion across devices, backups, logs and SIEM copies. Test for re-identification. |
| Incident handling | [Wazuh and Splunk](siem.md) can receive limited decision metadata. Responders can investigate an individual attempt. | Validate actual ingestion, incident classification, reporting obligations and escalation deadlines. |
| Third-party model services | [Profile review](model-gateway.md) exposes destinations, disclosure choices and budgets. | Assess providers, subprocessors, transfer arrangements and retention. A command may contain credentials. Prefer local explanations when disclosure is unnecessary. |

## Where regulation enters the discussion

- [EU AI Act, Article 14](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-14)
  addresses human oversight of high-risk AI systems, including over-reliance
  on outputs and the ability to disregard them. Check the intended purpose,
  classification, dates and your role first. Coding assistance alone does
  not establish high-risk status. Reassess any proposed use to evaluate
  workers. Two steps by one person never establish independent review.
- [GDPR, Articles 5, 6, 25, 32 and 35](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng)
  inform purpose limitation, minimization, lawful processing, protection by
  default and risk assessment. Linkable device and request identifiers can
  still be personal data. A confirmation code cannot supply the legal basis
  for monitoring employees. Assess whether a data protection impact assessment
  is required before collection.
- [NIS2, Articles 21 and 23](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng)
  address risk management and incident reporting for entities in scope.
  Access restrictions and incident records can support those processes.
  Check applicable national law. A policy exception alone cannot establish
  a reportable incident.
- For German workplaces, review [BetrVG section 87(1)(6)](https://www.gesetze-im-internet.de/betrvg/__87.html)
  with the appropriate employee representatives before introducing tooling
  capable of monitoring conduct or performance. Involve privacy and legal
  specialists early, including for observation pilots.

## An example of a decision worth documenting

A team wants to track how often a cleanup is proposed. Give its policy
maintainers a count over a sufficiently large population and time period.
Keep individual timelines and commands out of that view. If a loss is
reported, assign a case, record the reason for access and use independent
custodians. Check the history of the policy, the quality of the warning
and the host's execution log. Record unresolved questions explicitly.

Never turn confirmation counts into employee rankings or automated
disciplinary decisions. No number of signatures establishes fault.
A pilot cannot certify compliance or establish the admissibility of evidence.
