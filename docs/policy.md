# Write and test policies

A policy decides offline which actions are allowed, reviewed or denied. Version
1 matches exact command text. Version 2 adds argument lists, files, HTTP and
MCP. Version 3 adds reviews and action classes. Use version 3 for new policies.
The [reference](reference.md#policy-file) lists every setting.

Claude Code supports Bash and optional
[file and MCP handlers](action-contract.md#file-and-mcp-tools).
Other integrations, including HTTP, must call `check`, interpret its
response and enforce the decision against the same immutable input.

## Try a decision

Use the [sample rules](../examples/actions.toml) and
[labeled actions](../examples/action-cases.toml) in a disposable checkout.
Gjallarhorn refuses files that other accounts can write. Some systems create
them that way, so run `chmod -R go-w examples` once.

```sh
printf '%s\n' '{"kind":"file.read","path":"/workspace/README.md"}' |
  .venv/bin/gjallarhorn check --config "$PWD/examples/actions-local.toml"
.venv/bin/gjallarhorn compare --current examples/team-a.toml \
  --candidate examples/actions.toml --cases examples/action-cases.toml \
  --require-allow-coverage
```

`check` reads one UTF-8 JSON object up to 1 MiB and writes one decision
containing `request_id`, `kind`, `verdict`, `reason`, `rule_id` and `response`.
It appends a local audit record. It performs no proposed action. Inspect
`response` and treat missing, malformed or inconsistent output as a block.

| Response | Exit | Host behavior |
| --- | --- | --- |
| `block` | 2 | Stop this action. |
| `continue` | 0 | Run the host's normal permission checks. In observation mode even errors continue. |
| `approve` | 0 | Explicit approval in delegation mode only. Keep delegation confined to isolated tests. |

## Matching

Keep existing unversioned policies for exact strings. To opt in, set
`version = 2` at the top of a new policy revision. Rules still need unique
IDs and an `effect` of `allow` or `deny`. Use one of these forms per rule.

```toml
version = 2
revision = "example-2"

[[rules]]
id = "status"
effect = "allow"
argv = ["git", "status", "--short"]
cwd = "/workspace"

[[rules]]
id = "inspect"
effect = "allow"
steps = [["pwd"], ["git", "status"]]
operators = ["&&"]

[[rules]]
id = "read"
effect = "allow"
action = { kind = "file.read", path = "/workspace/README.md" }
```

Shell input has `kind = "shell.exec"`, `command` and optional `cwd`. Hosts
must supply a trustworthy current directory. For Claude Code it comes
from the top-level `cwd`. Missing `cwd` cannot satisfy a scoped allow.
In version 2 only single-step allows may specify a directory. Version 3
also supports [scoped command chains](#scope-a-frequent-operation). An unscoped allow still
applies everywhere, so remove broad rules when introducing a restriction.

- One to eight steps, up to 64 words per step and 4096 characters total.
  Literal words use ASCII letters, digits and `_./:@+,=-`. The program
  word excludes assignments and shell control keywords. Spaces and tabs
  between words are equivalent. Leading and trailing spaces and tabs are
  ignored. Quotes, expansion, escaping, redirection, comments, newlines
  and unsupported syntax produce an `unclassified` review. It follows the
  same path as an unmatched action, including the judge. Recognized
  denials still apply and no allow can match. Input over 4096 characters
  is denied. Organizations and teams can [block unclassified commands](guardrails.md#exceptional-review-of-incomplete-and-over-limit-commands) instead.
- Use `&&`, `||`, `|` or `;` between steps. Every argument, position, step
  and operator of an allow must match. Individual allows never compose.
  A denial wins for any matching contiguous sequence, including a single
  step. This is a lexical comparison. Branch reachability is irrelevant.
- Organization denials win over team denials. Within each layer the
  longest matching denial wins, then the leftmost, then the first
  declaration. This order includes both submitted and normalized spellings
  and also applies to the parts found in an incompletely parsed command.
  A scoped allow takes precedence over an unscoped allow.
  The last identical allow wins. An unmatched action requires review.
- When the team or organization uses v2 or v3, structured shell checks
  also apply to personal restrictions, including v1 denial files.
  Legacy denials also cover recognized spacing variants and fragments.
  Legacy allows still require exact spelling. An unsupported shell string
  cannot receive an allow. With both layers at v1
  the original whole-string decisions apply.
- No shell is started for parsing. The caller still controls executable
  lookup, aliases, environment and the files on disk. A matching command
  can have different effects in different workspaces.

Non-shell rules and labeled cases use `action = { ... }` with the same
fields as the JSON adapter. All fields are matched exactly. Unknown fields
and duplicate JSON keys are errors. To cover a whole folder or tool, use a
[broad restriction](#restrict-a-path-or-an-mcp-tool).

| Kind | Required fields besides `kind` | Boundary |
| --- | --- | --- |
| `file.read` | `path` | Literal absolute path |
| `file.write` | `path`, `sha256` | Lowercase digest of the proposed bytes |
| `http.request` | `method`, `url` | GET or HEAD with a literal HTTPS URL, lowercase ASCII host and simple path. No credentials, port, query or fragment. |
| `mcp.call` | `server`, `tool`, `arguments` | Two identifiers and an object. Key order is ignored. Array order and value types matter. No floating point. TOML cannot represent null. |

Literal paths preserve no-break spaces (U+00A0 and U+202F), including those
in macOS screenshot names. Update all readers before publishing rules with
these characters or long Windows filenames containing a tilde and digit.

Paths exclude empty, dot and parent components. The checker cannot
establish filesystem identity, inspect file content, bind a connection
to a destination or verify an MCP server. The integration must compute
the digest, prevent changes after assessment, check redirects separately
and reject unmodeled execution options. These checks do not intercept
arbitrary filesystem, HTTP or tool activity on the machine.

## Restrict a path or an MCP tool

A version 3 policy can deny or review every file change below a path and every
call of an MCP tool, whatever the content or the arguments are.

```toml
[[rules]]
id = "migrations"
effect = "review"
action = { kind = "file.change", path = "migrations" }

[[rules]]
id = "delete-repository"
effect = "deny"
action = { kind = "mcp.call", server = "github", tool = "delete_repository" }

[[rules]]
id = "mail"
effect = "deny"
action = { kind = "mcp.call", server = "mail" }
```

| Action | Covers |
| --- | --- |
| `file.change` with an absolute `path` | Write, Edit and patch of this file, or of anything below this folder |
| `file.change` with a relative `path` | The same in every folder. `migrations` matches `/work/app/migrations/1.sql`. It is not relative to the working directory. |
| `mcp.call` with `server` and `tool` | This tool with any arguments |
| `mcp.call` with only `server` | Every tool of this server |

- These rules can only `deny` or `review`. An `allow` must name the complete action.
  Organization and personal policies can only `deny`, as with other rules.
- They win over an allow for a single action. A denial wins over a review.
- A patch matches as soon as one of its paths matches, including the target of a move.
- Whole path components are compared. `migrations` does not match `migrations-old`.
  There are no wildcards. A rule with `*`, `?`, `~` or a variable at the start is refused.
- Letter case and a leading `/private` make no difference. On Linux a rule can
  therefore also match a file whose name differs only in case. A path with empty,
  dot or parent components from the host is already an input error.
- Server and tool are the names in `mcp__SERVER__TOOL`, with exact case. The same
  server registered under another name needs its own rule.

**A path rule compares the text of the path.** It does not follow links, so a
link to the folder from elsewhere is not covered. It does not apply to reading
or to shell commands such as `rm` or `sed -i`. [Classes](reference.md#action-classes)
can restrict those by what they do. The host must send the tool to Gjallarhorn at all. Register the
[file and MCP handlers](action-contract.md#file-and-mcp-tools).

Update the server first, then the devices, and only then publish such a rule.
Version 0.5.0a4 and older refuse the whole policy. A device then keeps its previous
policy until that expires, and blocks afterwards. Set
[`minimum_client_version`](organization-rollout.md#require-a-minimum-client-version)
so that the server tells older devices to upgrade.

Try the [example](../examples/restrictions.toml) with its
[cases](../examples/restrictions-cases.toml):

```sh
gjallarhorn compare --current examples/actions.toml \
  --candidate examples/restrictions.toml --cases examples/restrictions-cases.toml
```

## Draft a rule from a command

`gjallarhorn rule` reads a command the way the hook does and prints a rule with a
matching test case. Run it in the folder where the agent works.

```sh
gjallarhorn rule --allow 'npm test'
gjallarhorn rule --deny 'git push --force origin main'
```

```toml
[[rules]]
id = "npm-test-1f0c2a"
effect = "allow"
argv = ["npm", "test"]
cwd = "/home/me/project"
```

- An allow applies to the current folder. `--anywhere` removes this limit. The
  folder must be spelled as the host reports it, which matters with symbolic
  links.
- A denial applies in every folder, in a chain of commands, behind a wrapper such as
  `sudo` and with global options such as `git -C`. If an [action class](reference.md#action-classes)
  covers similar commands, the output names it.
- A command with variables, quotes or redirections gets no rule. For a denial you
  get the class instead, if there is one.
- On Windows the command is read as PowerShell. Use `--shell bash` for Git Bash.

The command writes nothing. **Review the rule and add it to the policy yourself.**
If the policy has a list `rules = [ ... ]`, use the printed one-line form.
Anyone who can run commands can also draft a rule, including an agent. The policy
needs `version = 3`. Then [preview the change](#preview-a-policy-change) with the
test case.

## Layer rules

Version 3 extends [literal rules](#matching) with `effect = "review"`
and a `[classes]` table. Classes can only review or deny. A denial wins
over a review or allow. List explicit rules first, including `rules = []`
for a class-only policy. Use the existing approval and rollout process.
The preview shows class changes separately. Only the supplied test cases
and known literal actions can be simulated. The preview assumes no
human override. Add positive and negative cases for every changed class.

An example organization baseline follows. The minimum protects devices
running a valid signed snapshot against a lower configured mode. A minimum
of `enforce` accepts only that mode. A minimum of `guard` also accepts
`enforce`. Omit the minimum for a mixed observation pilot.

```toml
version = 3
revision = "org-1"
minimum_mode = "guard"
reviewer_keys = []
rules = []

[classes]
"file.ssh" = "deny"
"cluster.namespace" = "deny"
```

For managed devices a missing baseline or an omitted or empty reviewer list disables exceptions. Populate it with authorized
Ed25519 public keys as lowercase hex. Standalone clients use their locally configured key. The server checks signed
outcomes against both the referenced and current organization key lists.
Before rotating a key, drain pending receipts while both keys are trusted.
After revocation, late uploads signed with that key are stored and marked `superseded_by`.
They never release a waiting action. Records invalid under their cited policy
are still refused and stop the queue. Preserve refused local records for investigation. The
private action is committed by a digest. A device can misreport facts or
omit events. A receipt proves neither execution nor physical presence.

To tighten local policy, add `personal = "personal.toml"` at the top level
of the device configuration. The file uses a deny-only policy with its
own revision. Minimum mode, reviewer selection and advice are forbidden
there. Personal rule names stay on the device. An organization denial
always wins in a blocking mode. A personal denial needs at least the
confirmation of the review it replaces.

## Explain a team rule

Version 3 accepts five optional single-line fields on individual rules.
The owner can use up to 80 characters and each other field up to 300.
Write for developers and team readers. Keep secrets and personal details
out of this text. The host can forward explanations to a model.

```toml
[[rules]]
id = "build"
effect = "deny"
argv = ["touch", "build.flag"]
description = "Create or update a build marker."
rationale = "Only the Payments CI pipeline may mark a build."
impact = "A manual marker could trigger downstream automation."
alternative = "Start a build through the Payments pipeline."
owner = "Payments"
```

The signed assignment includes the text. A reviewer sees the guidance
alongside the action, with the revision of the team that supplied the rule.
The decision trace and team snapshot look up the
historical revision. Changing the wording requires a new revision and
does not change past explanations. For an additional team's rule, the trace
uses the recorded generation and shows its guidance, `rule_team`,
`rule_generation` and `rule_author` only with matching trace access to both
teams. A device assignment alone grants no reporting access.
Class rules retain the built-in text.

## Tighten individual team rules

A version 3 review or deny rule can set its own stronger requirement.

```toml
[[rules]]
id = "review-context"
effect = "review"
argv = ["pwd"]
confirmation = "fido2"
```

Use `block` to prohibit exceptions. Omit the field for normal inheritance.
The hook checks overlapping literal rules across all assigned teams,
including each recognized step in a chain. A weaker first match cannot
cancel another matching rule's restriction. For exceptional review of a
partially analyzed or oversized action the strictest individual requirement
in the assignment applies. Use guard or enforce. Review the settings
comparison even if a simulation shows the same verdict for both revisions.
The server can verify the cited rule independently. It cannot reconstruct
every overlapping match from a minimized event without the action.

## Scope a frequent operation

[Protected workspace](../examples/protected-workspace.toml) is an
alternative team example for a disposable checkout. It authorizes exactly
three spellings of Git status in `/workspace`. Extra flags, another
directory, missing directory information or a new chain still need
review unless another restriction applies. Choose the actual trusted
working directory and check that the host provides it. A directory string
does not authenticate the executable, configuration or repository.

```sh
gjallarhorn compare --current examples/guard-policy.toml \
  --candidate examples/protected-workspace.toml \
  --cases examples/protected-cases.toml --mode guard --require-allow-coverage
```

This example keeps the original guard class restrictions and strengthens
selected ones. It replaces the literal rules, including the previous
unscoped allows for `pwd` and `whoami`. The restrictive classes were
chosen after inspecting the [development matrix](evaluation.md#deterministic-policy-matrix).
All 500 critical and compound examples now get deny. All 500 routine
examples still get review because they lack a working directory and
use different arguments. These results demonstrate regression coverage
only. A lexical classifier can miss aliases, nested code, wrappers and
unfamiliar options. Upgrade readers before activating new classes.

Version 3 also accepts a directory on an explicit chain allow.

```toml
[[rules]]
id = "branch-and-summary"
effect = "allow"
cwd = "/workspace"
steps = [["git", "branch", "--show-current"], ["git", "diff", "--stat"]]
operators = ["&&"]
```

This example uses TOML array-of-tables syntax. In a policy with an inline
`rules = [ ... ]` list, add an inline table to that list instead. Do not mix
both forms. The host must supply the **initial** working directory. The
rule matches the entire sequence including operators. A different operator,
another step or a missing directory cannot match this rule. Denied
fragments and restrictive classes retain precedence. The hook cannot
track directory changes inside a command. Review each step before allowing
a sequence. Upgrade all readers before using this version 3 extension.

## Command review size

With a version 3 policy the default is 4096 Unicode characters, counted
before whitespace normalization or PowerShell alias expansion. A version 3
organization baseline can
set `max_command_chars = 256` at the top level (1–4096) to keep reviews
short, as the enterprise example does. Teams may lower the limit. A longer
fully parsed command receives `split_required` unless an organization veto
already applies. A longer unclassified command is denied without an exception.
The normalized PowerShell reading must also fit the analyzer's fixed limit
of 4096 characters.
A judge that receives full commands accepts up to 4096 bytes. A command close
to the default limit with many non-ASCII characters is reviewed without advice. The agent must propose separate actions. Each one
receives a fresh decision. By default there is no exception. Splitting is never automatic.

For recognized chains the review includes numbered local risk descriptions
and keeps the original command. When parsing is incomplete, the explanation
and audit class use the same priority for recognized risks. A matching class
rule still supplies its own explanation. Priority cannot determine runtime
effects or branch reachability.

## Literal tool prefixes

Structured policies also check restrictive matches after removing known
literal prefixes such as `sudo -u deploy --`, `env -u TEMP` and
`nice -n 10`, absolute executable directories and selected global Git,
Docker and Helm options. An allow still needs the actual submitted words
and any required working directory. Unknown wrapper options and incomplete
option operands make the command unclassified. Plain `env` and `nice` are
complete commands and can match exact rules. This bounded vocabulary
does not resolve executable contents, shell aliases or environment state.

The built-in analyzer recognizes common literal process wrappers, including
`timeout`, `nohup` and `setsid`. It also checks wrapped interpreters in
pipelines. System path checks consider both the original and lexically
normalized absolute path, without following symbolic links. Add a
`"cluster.manifest"` class rule for deletion by manifest or kustomization.
Gjallarhorn does not read manifests to infer the affected resource types.

For partial parses of up to 4096 characters the engine also checks
recoverable literal segments before and after the unknown part for
organization vetoes. A separator inside a quoted string can cause a
conservative block. Simple comments after plain words end at the newline.
Separators in these comments do not create command fragments. Recovered
segments never authorize execution.
Larger inputs stay blocked even when exceptional review is enabled.

## Programs that load more code

An allow for `git status` checks the command. Depending on the repository,
Git can also run [hooks](https://git-scm.com/docs/githooks). A test runner
can execute a test the agent just wrote. The original tool request does
not describe every operation inside that process.

Run `gjallarhorn validate --config /absolute/path/device.toml` or preview
the candidate policy with `compare` or the team console. The warning
identifies up to eight allow rules by ID, even when another restriction
already applies. It never includes the arguments. There is no extra prompt
for an ordinary allow unless you configure a restriction.

For a team that wants to review these calls, try this version 3 example
in observation first. It reviews even the exact Git allow below.

```toml
version = 3
revision = "project-1"
rules = [{id="status",effect="allow",argv=["git","status"]}]

[classes]
"code.indirect" = "review"
```

The class covers Git, common build tools, package managers, test runners,
shells and interpreters by executable name. The [catalog](../src/gjallarhorn/catalog.py)
lists the recognized names. This is intentionally broad across subcommands.
It can include a help request and miss a renamed executable. A version 3
organization baseline can use `deny` to veto the whole class. Evaluate
the impact on normal work first. No additional policy is enabled on upgrade.

A [control-file rule](action-contract.md#protect-control-files) covers
selected direct writes. It cannot inspect code already in a project.
Keep unfamiliar repositories and build jobs in an isolated environment
with limited credentials and native tool restrictions.

## Connect a shell parser

The built-in analysis is lexical and does not follow every Bash construct.
An organization that does not accept that can connect a real parser. None is
bundled. The parser supplies structure and the policy decides.

```toml
shell_check = "external"
```

Set this at the top level of a version 3 baseline or team policy. The
baseline's choice wins.

| Value | Parser |
| --- | --- |
| `external` | Your own service on the device. Set `shell_parser_socket = "/run/example/parser.sock"` at the top level of the device configuration. |
| `tree-sitter-bash` | A worker using the optional `shell-check` extra. Install it in the hook's virtual environment from your package source. |

- Commands found by the parser can add denials, class restrictions and
  per-rule requirements, including inside `bash -c "..."`, `eval` and
  substitutions. They never create an allow.
- Everything else stays an ordinary review with a model explanation.
- An allow also needs the parser to read the same literal words and
  operators. If the readings differ, a person decides.
- The setting is a requirement. If the parser is missing, fails or takes
  more than two seconds, guard, enforce and advise block each shell command
  and print `shell_parser_unavailable`. Run `gjallarhorn validate` on a pilot
  client before rollout. A policy preview cannot check clients.

An external parser accepts a connection on the Unix socket, reads the command
until the end of the stream, writes one JSON object and closes. The socket
and its directory must belong to root or the current user, and others must not
be able to write to the directory.

```json
{"commands": [["git", "status"], ["tail", "-n", "5"]], "chain": [["git status", "tail -n 5"], ["|"]]}
```

`commands` lists each simple command with quotes removed. Leave it empty for
a syntax error. `chain` holds steps and operators if the whole input is a
plain chain of literal words, otherwise `null`. The command text can contain
secrets. The parser must not run it.

The worker for `tree-sitter-bash` starts for each shell command in isolated
mode with an empty environment. No shell is invoked. Neither parser knows the
contents of scripts, the live filesystem or runtime expansion.

### Compare parsers before rollout

Run `gjallarhorn compare-shell --cases examples/guard-cases.toml` with
the optional extra installed. The offline comparison reads a local test
corpus and emits counts only. It never issues approvals or runs commands.
`agree` means both parsers recognized the same steps. Inspect
`external_reject`, `local_reject`, `both_reject`, `different` and
`too_long` before requiring agreement. Non-shell cases count as
`not_shell`. A missing or failed worker stops the comparison with exit 1
and an incomplete count. Agreement says nothing about whether an operation
is safe in its intended environment.

## Preview a policy change

[Policy as code](git-policy.md) covers offline pull request checks,
commit-bound proposals, independent approval and drift detection.

```sh
.venv/bin/gjallarhorn compare --current examples/team-b.toml \
  --candidate examples/team-b-next.toml --cases examples/acceptance.toml --require-allow-coverage
```

This offline check evaluates five labeled cases without running their commands
or writing audit events. Switching from B1 to B2 changes two verdicts but only
one host response in enforcement mode. The report lists rule and case IDs
without raw commands. A mismatch returns exit code 1. Invalid inputs return
2. Use `--mode observe` or `--mode delegate` to compare response behavior.

The `interventions` section compares how many expected allows would be
blocked before human confirmation. It lists unmatched routine case IDs
and expected denials that would get a weaker verdict. Observation can
show zero blocks even when the verdicts disagree with the labels. The
preview applies the same outage routing to labeled and uncovered inputs
without a model call. An escalating judge defaults to `elevated` (deny).
The judge summary omits `escalate` for the default guard and enforce
behavior. Explicit `true` also escalates in advise mode.

`review_settings` appears when requirements for a review change. Its `changed_actions`
names rules with a `confirmation` setting that now apply to another action.

The summary counts labeled cases. The separate `coverage` section lists
effective verdict changes for rule inputs outside the corpus, including
removed denials. With `--require-allow-coverage` a new allow without a
labeled case also returns exit code 1. Organization denials and team rule
precedence still apply. The labels describe the intended pilot policy.

For a team update, [review a plan against both live policy layers](team-operations.md#review-a-team-update)
and apply the reviewed digest.

### Preview the guard example

The 112 [synthetic regression cases](../examples/guard-cases.toml) cover
literal rules, near misses, compounds, files, MCP and HTTP. Their expected
outcomes describe the sample policy. They cannot establish production
accuracy or the false positive rate of a model.

```sh
gjallarhorn compare --current examples/actions.toml --candidate examples/guard-policy.toml \
  --cases examples/guard-cases.toml --mode guard --require-allow-coverage
```

## Rollout and evidence

Upgrade the service, operator tools and clients before enabling v2.
Older clients reject the new syntax and may keep a previous valid cache
until expiry. Check rollout reports. Use `compare` or `control plan` with
typed cases and inspect the `judge` change separately. The preview checks
the rule actions in both revisions plus the labeled inputs. Supply a
canonical case for each new allow, including v1 to v2 shell migrations.
Add negative cases for extra arguments, different directories and chains.
Coverage cannot enumerate all possible inputs. A receipt can establish
that the reported rule could win for a representative input. It cannot
reconstruct the actual action. For structured shell rules, the collector
checks the recorded mode and can use a compact spelling of the operators
or an assigned team's matching directory or chain as a representative
input. The cited rule must still win across the combined policy.

See [action tests](../tests/test_actions.py), [loopback fixtures](../tests/test_judge.py)
and [managed checks](../tests/managed/test_actions.py). The provider tests
use synthetic responses. Model quality and compatibility with a particular
installed model remain unmeasured.
