# Experimental Kiro replay

This command exercises a **synthetic Linux shell fixture** and a second one reconstructed from a
shell event recorded from Kiro CLI 3.11.0 (`examples/kiro-live.json`). The [live adapter](guardrails.md#host-adapters) uses the same decoder.
An external tester using Kiro CLI 3.11.0 on a disposable Linux host reported an allowed command running and
denied commands leaving no marker file. Hook failure, competing hooks and tools other than
shell are untested. Keep it out of active hook settings until you have tested them.

## Reproduce the contract test

Run from the checkout after `uv sync --locked`. The examples write a local
audit file. They never run the proposed shell command.

```sh
.venv/bin/gjallarhorn kiro-replay --config "$PWD/examples/local.toml" < examples/kiro-status.json
.venv/bin/gjallarhorn kiro-replay --config "$PWD/examples/local.toml" < examples/kiro-live.json
tail -1 examples/audit.jsonl

# The Claude fixture should fail with exit 2 and invalid_event.
.venv/bin/gjallarhorn kiro-replay --config "$PWD/examples/local.toml" < examples/status.json
```

| Case | Expected process output |
| --- | --- |
| Allow in enforce mode | Exit 0, empty stdout and stderr |
| Deny, unknown or invalid input in enforce mode | Exit 2, empty stdout, diagnostic on stderr |
| Observe with a valid config | Exit 0, no permission decision |
| Delegate | Exit 2 with unsupported_mode |
| Missing or untrusted configuration | Exit 2 with invalid_config |

A missing audit destination also blocks enforcement. Observation can
continue with an audit warning. Only use neutral rule identifiers. The
diagnostic can contain the rule ID and request ID, and the host may pass
it on to a model.

## What the sources establish

* The [tool reference](https://kiro.dev/docs/reference/built-in-tools/)
  lists shell aliases. The [migration guide](https://kiro.dev/docs/cli/v3/hooks-migration/)
  also uses shell as a matcher group. Neither establishes which spelling
  a particular installed version sends in a shell event.
* The [hook examples](https://kiro.dev/docs/hooks/types/) illustrate a
  PreToolUse envelope with tool input for an MCP tool. A shell event recorded
  from Kiro CLI 3.11.0 carries `tool_input.command` together with `description`, `cwd`,
  `start_in_background` and `timeout`, with null for the unset ones. The decoder accepts
  those five fields and rejects any other. It requires a null or false `start_in_background`,
  a null or positive integer `timeout`, a null or string `description`, and a `cwd` that is null
  or equal to the event's `cwd`.
  [Tests](../tests/test_kiro.py) cover `shell`, `execute_bash` and
  `execute_cmd` as aliases. The parser rejects a top-level
  `parameters` field, duplicate keys and additional shell options.
  The replay makes no claim about Windows command semantics.
* The [CLI exit codes](https://kiro.dev/docs/reference/exit-codes/)
  specify exit 2 for a PreToolUse block. The test only checks what this
  executable returns.

The local audit source is `kiro_replay`. Use a separate test directory.
A managed configuration writes to its normal queue. An uploader may
forward those records later. Keep trial data in a dedicated team and
upgrade the server first so the new source is accepted. When the
previous UTC day meets the reporting threshold, its counts include a
`kiro_replays` subtotal. Authorized investigators can check individual
sources in the audit view. All sources are claims
from a device.

## What still needs a host test

In an authorized disposable environment, record the CLI version, OS,
hook matcher, event name, tool name and input field types using a known
harmless test action. Reconstruct synthetic fixtures locally. Leave real
payloads, credentials, command history and workspace identifiers out of
the repository. Verify marker creation independently for allowed, denied,
unknown and observed actions. Check native permissions, competing hooks,
timeouts and a missing handler. Record which failures prevent execution.
Review the results before enabling any new host integration.
