# Team console and independent policy review

The CLI opens a temporary local web console for one credential. It uses
the central team API for every protected operation. A federated user
can switch between explicitly granted teams. Local tokens belong to one
team. An operator can require a second admin for every policy publication
in a team, including new rollback revisions. A
[canary rollout](canary.md) lets reviewers authorize a specific fallback
in advance and test the candidate on selected devices.

![Team overview with synthetic receipts and two devices](console.png)

## Try the whole flow

Run `docker compose up --build` at the root of your checkout with
local Docker and free TCP ports 8765 through 8767. Use the exact
`127.0.0.1` addresses. The three roles have distinct codes in the
terminal and container logs. Anyone with a code and access to that port
can act as that role for up to 15 minutes. Keep this on a trusted machine.

The demo target adds the exercise scripts to the normal image. Only the
three browser ports are published, all on host loopback. The API listens
inside the demo container. PostgreSQL uses a shared Unix socket with
local trust and keeps its data in memory. Use synthetic inputs only.

1. Open the author, reviewer and reader addresses printed by the command.
   Each tab needs its own temporary code. The demo uses a disposable
   database with synthetic decision history and two devices.
2. In the author tab open **Policies**. Load
   [team-b-next.toml](../examples/team-b-next.toml) and
   [acceptance.toml](../examples/acceptance.toml). Select **Run simulation**.
   The status case changes from deny to allow. The identity case changes
   from review to deny. Both of the latter outcomes block in enforcement.
3. Inspect the organization layer if present, changes outside the cases,
   new allows and judge disclosure. **Submit for review** creates an
   immutable proposal. B1 remains the active policy.
4. In the reviewer tab open **Reviews**, inspect B2 and supply labeled
   cases. Use the same synthetic cases for this exercise. In a real
   review choose independent cases. Simulate, verify and approve.
5. Refresh the reader tab. B2 now appears in history with the author
   and reviewer. The workstation still reports B1 until the device syncs.
   Select **Audit**, filter by response and open a trace. Receipt counts
   show requested actions and responses. A device can omit receipts.
6. In another terminal, run `docker compose exec demo python -m scripts.compose_demo sync`.
   Refresh **Devices** to see workstation on B2. The second laptop stays
   pending to illustrate an outstanding installation.
7. End the sessions, press Ctrl+C in the first terminal and run
   `docker compose down -v`. Repeat from the start to get fresh codes
   and a new database after expiry.

## Developer alternatives

With uv, Docker Compose on a local Unix socket and a cached
[pinned PostgreSQL](managed-pilot.md#run-the-demo) image, run `uv run --locked --extra server python -m scripts.console_demo`.
This variant runs Python on the host. Type `sync` at the prompt for step 6
and press Enter on an empty line to shut down.

For a browser check, install the locked test dependencies from the
checkout and run both synthetic sessions. Use an installed Chromium or
Google Chrome, or set `CHROMIUM` to the absolute path of the executable.

```sh
uv sync --locked --extra server
npm --prefix scripts ci --ignore-scripts --no-audit --no-fund
scripts/check-browser.sh
```

`scripts/test-console-recovery.cjs` runs first. It answers every request from
the test itself and checks failed requests, repeated steps and comparisons.
The model session checks independent review, local input comparison and
the ability to score an exported report offline. The team session uses three
separate browser contexts, tests a failing case before submission and
captures only synthetic views when `--screenshots` names a new directory.

```sh
CHROMIUM="$(command -v chromium)" .venv/bin/python -m scripts.console_demo \
  --browser-test --screenshots .local/console-check
```

To test the Docker variant instead, start a fresh Compose demo and run
`CHROMIUM="$(command -v chromium)" node scripts/test-console.cjs --compose`
from a second terminal. The test reads the temporary codes from Compose
logs, changes policies and ends all sessions. Clean up as in step 7.

## Explore administration and security operations

Run `python -m scripts.model_demo` in the development environment with
local Docker Compose. Use the printed loopback address and session code.
The disposable Security, Platform and Payments teams each contribute
signed synthetic decisions. The demo uses simulated model providers.

| View | Try this |
| --- | --- |
| Devices | Inspect an [agent registration](agent-identity.md) and its parent. |
| Audit and Findings | Open a decision trace and [assign an investigation](findings.md). |
| Intelligence | [Prepare four scoped cases](audit-learning.md#policy-intelligence) from a recurring review. |
| Organization | Compare aggregate team evidence using a [separate reporting grant](audit-learning.md#central-security-console). |
| AI & Models | Compare [registered profiles](model-gateway.md), check for conflicting inputs and [score downloaded ratings](model-gateway.md#score-a-downloaded-comparison-offline). |
| Independent review | Start the demo with `--review`. Submit a model change in one session and review its destinations in the second. |

Only policy preview cases stay local. Model evaluation samples go to the
gateway and may be sent to a configured provider. Use synthetic data.

## Use an existing API

Stop older writers and follow the [upgrade procedure](upgrade.md#upgrade-an-existing-pilot).
Migration 010 adds review settings, proposals and decisions.
Migration 011 adds staged distribution and rollback. Reapply the
[runtime grants](../examples/runtime-grants.sql) as the operator. Run
matching versions of the CLI and service. Existing teams start in direct
mode. Standalone installations need no database.

```sh
gjallarhorn control memberships --url "${api:?Set the collector URL}" --token-file "$state/access.token"
gjallarhorn control console --url "${api:?Set the collector URL}" --token-file "$state/access.token"
```

For [browser sign-in](federation.md#browser-sign-in), replace `--token-file`
with `--federation` and the operator's public configuration path. This
mode keeps the access token in memory and requests read access by default.
The console also closes on token expiry in this mode. Add `--scope admin`
for policy work. Pass `--url` and `--ca-file` for a managed HTTPS origin. Use the printed
loopback address and enter the session code from the terminal. The
session ends after 15 minutes, on **End session** or when the process
stops. Save drafts elsewhere before expiry. Restart to renew. A new
issuer access token also requires a fresh process.

- The CLI keeps the API token out of the
  browser. The first tab to redeem the one-time terminal code receives a
  separate bearer secret held in page memory. Reloading the page loses
  that secret. Restart the CLI to sign in again. Anyone with an unused
  code or the active secret and access to the listener can exercise your
  permissions. Keep the terminal and browser private. Avoid sharing logs,
  developer tools, clipboard history or a session with other users.
- If the console accepts the code but cannot load your teams, select
  **Open console** again without a code. A failed request leaves an open
  form and its entries in place. Confirmations for a policy or canary close
  first and report the failure on the page. The policy draft stays in the
  editor. When the session ends or expires, the console clears every page,
  dialog and draft.
- The listener binds to IPv4 loopback on a random port by default. Keep
  it local. It checks Host, Origin and the session header on data requests.
  It accepts a fixed set of operations. It has no public login or session
  store. Browser extensions and local processes are within the workstation
  trust boundary.
- Readers see devices, verdict counts, responses, receipt details and
  policy history metadata. Admins can read rule text and historical
  revisions, inspect human grants, draft changes and review proposals.
  Device credentials have no console privileges. Role changes are
  checked on the API. Restart after a membership change to refresh the
  selector.
- The overview counts the previous UTC day by server receipt time. The
  audit view pages through retained records in groups of 50. Filters
  use exact matches. Counts can include observation and synthetic
  replays. A deny in observation mode still leaves the host in charge.
- A draft loaded from history needs a fresh revision. Policy preview cases stay
  on the operator workstation. Submitted rule text, including any
  embedded paths or command literals, is stored in PostgreSQL. Rejected
  and withdrawn proposals remain in the database. Keep secrets out of
  rules and protect backups accordingly.

## Enforce two administrators

Use distinct grants controlled by separate people. In the operator shell
set `GJALLARHORN_DATABASE_URL` for the intended database. This example
starts with team B in setting generation zero.

```sh
gjallarhorn control review-mode --org pilot --team B \
  --expected-generation 0 --mode independent
```

The setting has its own generation. Each change increments it even when
returning to an earlier mode. The operator can restore `--mode direct`
with the current setting generation from `control inventory --org pilot`.
The API login has no grant to alter settings.

- In independent mode the API refuses direct publication. The author
  runs [control plan](team-operations.md#review-a-team-update) as usual.
  The preview reports `action = propose`. Applying the digest creates
  a proposal with an ID and leaves device assignments unchanged. The console
  shows this ID even if the next page fails to load. Check the ID before
  submitting the same revision again.
- The second admin should first inspect the exact candidate. The
  following example assumes a separate credential, the proposal ID
  and a file of independently labeled actions.

```sh
gjallarhorn control proposals --url "${api:?Set the collector URL}" --team B --token-file "$state/reviewer.token"
gjallarhorn control proposal --url "${api:?Set the collector URL}" --team B --id "$id" --token-file "$state/reviewer.token"
gjallarhorn control review --url "${api:?Set the collector URL}" --team B --id "$id" --token-file "$state/reviewer.token" \
  --cases "$state/review-cases.toml"
gjallarhorn control review --url "${api:?Set the collector URL}" --team B --id "$id" --token-file "$state/reviewer.token" \
  --cases "$state/review-cases.toml" --apply "$reviewed_plan"
```

Use `control reject` with the same team, ID and reviewer credential to
decline a proposal. Authors can use `control withdraw` with their own
credential. `control revision --team B --generation 1 --token-file FILE`
retrieves an older published policy for an admin. Lists show the latest
100 entries. Keep proposal IDs for historical lookups.

Approval checks the stored proposal against the current team, organization
and review settings under transaction locks. Changes to any of them or
revocation of the author make an open proposal stale. The approval and
publication commit in one transaction. Competing reviewers cannot both
publish the same proposal. On ambiguous outcomes check the proposal ID,
history and rollout before retrying.

Independent review distinguishes principal IDs. One person with two
accounts could control both. The operator and API service remain trusted.
The server enforces the distinct principals and publication preconditions.
The simulation and coverage gate run in the CLI and console. A custom API
client can skip these local checks. Organization denials remain an
[operator workflow](organization-review.md) with its own optional
two-signature requirement. Reconcile settings, pending
proposals and past decisions during [recovery](recovery.md).

See the [review tests](../tests/managed/test_review.py),
[session tests](../tests/test_console.py) and
[browser exercise](../scripts/test-console.cjs).

## Commission a team

On the admin overview expand **Set up this team**. Follow the links to
Policies, Devices and Audit. The checklist opens automatically before
the first publication or when no device reports the current revision.
These indicators describe the selected team. They cannot establish that
a particular hook is active. Verify both a permitted and a denied test
on the target workstation.

In Policies, expand **Active team and organization controls**. Compare
the effective length and receipt requirements, explicit mode floor,
exception paths and listed reviewers with the two source policies.
The summary uses the published revisions. Check the separate simulation
before accepting a draft. Additional team memberships, device-specific
key assignments, agent scopes and local rules require device validation.

In **AI & Models**, check the active revision and the current and projected
monthly warning bands. Exact spend, pending retries and live comparisons
stay internal. The page sends no provider health probe.
