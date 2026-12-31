# Use Gjallarhorn on Windows

Gjallarhorn runs natively on Windows 11 as a workstation for one person. It
checks Claude Code and Codex CLI, understands PowerShell and Git Bash, and can
ask you to confirm an action in a separate window. WSL is not needed.

Some things work differently than on Linux. This page describes them.

## What works

| Function | On Windows |
| --- | --- |
| Rules, classes, all modes, audit log | Yes |
| Claude Code | Yes, with the PowerShell, Bash, Write, Edit, Read and MCP handlers |
| Codex CLI | Yes, for PowerShell commands. Patches are covered by fixtures only. |
| Confirm actions yourself | Yes, over a named pipe |
| Local model that explains commands | Yes, only tested with a simulated service |
| Copilot CLI, Kiro | No. `host-settings` refuses them. |
| [Managed device](#managed-device) with sync and delivery | Yes |
| The server itself | No. Run it on Linux. |
| Browser view, sealed decision archive, incident capture, login activation, external parser socket | No |

**Checked** on Windows 11 with Python 3.14 and Windows PowerShell 5.1. Claude
Code 2.1.358 and Codex CLI 0.180.0 each ran an allowed command and blocked a
denied and an unmatched one. A local stand-in answered instead of a real model.
The same sessions passed on a managed device with a policy from a server.

## Install

You need uv, Git and the [GitHub CLI](https://cli.github.com/). No GitHub login is
needed. Use a normal account without administrator rights.

**Get the release.** If your organization gives you a package, set the variables at
the end from its approved release record instead. Take the newest tag from the
[releases page](https://github.com/gyllir/gjallarhorn/releases).

```powershell
$tag = "v0.5.0b2"
$repo = "https://github.com/gyllir/gjallarhorn"
$work = "$HOME\gjallarhorn-$tag"
New-Item -ItemType Directory $work | Out-Null
Set-Location $work
$ProgressPreference = "SilentlyContinue"
Invoke-WebRequest -UseBasicParsing "$repo/releases/download/$tag/gjallarhorn-$tag.zip" -OutFile release.zip
Expand-Archive release.zip download
git clone --depth 1 --branch $tag "$repo.git" source
git -C source -c "gpg.ssh.allowedSignersFile=$work\source\docs\release-signers" verify-tag $tag
$roots = gh attestation trusted-root
[IO.File]::WriteAllText("$work\trusted_root.jsonl", ($roots -join "`n") + "`n")

$package = "$work\download\package"
$bundle = "$work\download\manifest.sigstore.json"
$trusted_root = "$work\trusted_root.jsonl"
$verifier = "$work\source\scripts\verify_package.py"
$approved_commit = git -C source rev-parse HEAD
```

`verify-tag` must print `Good "git" signature for gjallarhorn-release`. Do not
write the roots with `>`: Windows PowerShell would save UTF-16, which the check
cannot read.

**Install.** The folder below your profile is only accessible to you,
administrators and the system.

```powershell
$app = "$env:LOCALAPPDATA\gjallarhorn"
New-Item -ItemType Directory $app, "$app\state" | Out-Null
uv venv --python 3.14 "$app\venv"
$py = "$app\venv\Scripts\python.exe"
$gj = "$app\venv\Scripts\gjallarhorn.exe"
& $py -I $verifier --package $package --commit $approved_commit `
  --tag $tag --bundle $bundle --trusted-root $trusted_root `
  --profile managed --install-python $py
& $gj --help
```

The verifier must print `"ok": true`. Otherwise it names the cause. If `uv` failed
during the installation, delete `$app\venv` and repeat from `uv venv`. The `managed` profile adds the packages for confirmations.

Write the configuration without a byte order mark. Windows PowerShell adds one
with `Set-Content -Encoding UTF8`, so use this:

```powershell
$state = "$env:LOCALAPPDATA\gjallarhorn\state"
[IO.File]::WriteAllText("$state\device.toml", @'
mode = "observe"
policy = "rules.toml"
audit = "audit.jsonl"
'@)
[IO.File]::WriteAllText("$state\rules.toml", @'
version = 3
revision = "W1"
rules = [{ id = "status", effect = "allow", argv = ["git", "status"] }]

[classes]
"file.system" = "deny"
"disk.format" = "deny"
"network.execute" = "deny"
'@)
& $gj validate --config "$state\device.toml"
```

Send one event to the hook. It does not run the command. Expect a line with
`"verdict": "allow"`.

```powershell
$OutputEncoding = New-Object Text.UTF8Encoding $false  # a byte order mark is an invalid event
'{"hook_event_name":"PreToolUse","tool_name":"PowerShell","tool_input":{"command":"git status"}}' |
  & $gj hook --tool PowerShell --config "$state\device.toml"
Get-Content -Tail 1 "$state\audit.jsonl"
```

Then create the settings and start a session.

```powershell
$json = & $gj claude-settings --profile standard --config "$state\device.toml"
[IO.File]::WriteAllText("$state\session.json", ($json -join "`n") + "`n")
claude --settings "$env:LOCALAPPDATA\gjallarhorn\state\session.json"
```

This writes the same bytes as `control activate-hooks`. `Out-File` would add
Windows line endings, and a [signed registration](devices.md#sign-expected-hook-registrations)
would not match.

Start with `observe` and read the audit log. Change `mode` to `enforce` or
`guard` and generate the settings again once the decisions fit. For Codex use
`host-settings --host codex` and trust the hook with `/hooks`.

## How PowerShell commands are read

Claude Code uses its PowerShell tool on Windows and Codex runs commands in
PowerShell. Gjallarhorn passes the text to the parser of Windows PowerShell 5.1
in the system folder. The parser only reads. It never runs the command.

The result is a normalized reading. Rules and classes apply to it, while the
audit and the confirmation window keep the original. The size limit counts
the submitted characters. Structured policies also block a normalized reading
over 4096 characters, even when aliases made the original shorter.
Cmdlet parameter names are lowercased. A cmdlet starts with a PowerShell verb such as
`Get` or `Remove`. Options of other programs such as `ssh-keygen -F` and quoted values
such as `'-Release'` keep their case.
Backslashes become slashes in every word, except in the `-Value` of a cmdlet.
A text with a backslash there never matches an allow rule.

| In the command | In the reading |
| --- | --- |
| `Get-Content`, `GET-CONTENT`, alias `gc` | `get-content` |
| `C:\Work\a.txt` | `C:/Work/a.txt` |
| `Remove-Item -Recurse` | `remove-item -recurse` |
| New line between commands | `;` |

Write rules in this form, for example
`argv = ["get-content", "C:/Work/a.txt"]`. A rule with `Get-Content` or a
backslash never matches.

- **An allow rule only matches literal words.** Variables, script blocks,
  redirections, `&` calls and expressions always need a decision. A denied
  command is still found inside them.
- **Aliases follow PowerShell 5.1.** There `curl` means `Invoke-WebRequest`.
  A deny rule for `curl` works too.
- **PowerShell 7 syntax** such as `&&` counts as a syntax error in 5.1. Such a
  command can never match an allow rule.
- **Nested code** in `powershell -Command` or in a script file is not analyzed.
  The first has class `code.embedded`.
- **If the parser does not answer**, the command is blocked in every mode except
  `observe` and `explain`. That includes computers with constrained language mode.

Bash commands from Git Bash are read as on Linux. Windows tools have the same
[classes](reference.md#action-classes) in both shells. Changes below `HKLM` and
in Windows folders count as `file.system`, and turning off Defender protection
or changing the execution policy counts as `mac.disable`.

**Umlauts and spaces.** Rules for commands take ASCII words without spaces. A
command with a path such as `C:\Users\Jörg\a.txt` or `C:\My Docs\a.txt` cannot get
an allow rule and always needs a decision. Run the agent in the folder and use
relative paths.

**Values keep their case.** `New-Item a -ItemType File` becomes
`new-item a -itemtype File`. A rule with `file` does not match. Let
[`gjallarhorn rule`](policy.md#draft-a-rule-from-a-command) write the rule from a
real command. Use single quotes inside the command, because PowerShell 5.1 drops
double quotes when it starts a program.

```powershell
& $gj rule --allow 'New-Item a -ItemType File'
```

## Paths in rules for files

Write, Edit and patches in system folders such as `C:\Windows\System32`
and `C:\Program Files` match `file.system`. This includes output redirected
by `cmd /c`, even with an attached operator such as `2>`. Reading those files alone
does not trigger this class.

Write a path with drive letter, for example `c:/work/secret.txt`. Case and the
direction of slashes do not matter. Gjallarhorn refuses network paths such as
`\\server\share`, short names such as `SECRET~1` for files, trailing dots or
spaces, and alternate streams. The short-name check measures each component
before lowercasing. Long names such as `quarterly-report~2025.txt`
are accepted. Links are not resolved, as on Linux.

A [restriction for a folder](policy.md#restrict-a-path-or-an-mcp-tool) such as
`C:/work/app` also covers `/c/work/app`. It does not cover `/work/app` without a
drive. A relative path such as `app/migrations` covers all of them. Write it with
forward slashes.

An agent started in a network folder cannot run any command. Use a drive letter.

## Who may change the files

Windows has no file modes. Gjallarhorn reads the owner and the access list
instead. Configuration and policy may only be writable for you, administrators
and the system. Nobody else may even read the audit log and keys. Folders
reached through a junction or symbolic link are refused.

An agent that runs under your account can change everything that you can change.
For more than a trial let an administrator own the program, configuration and
policy, and give your account read access only.

## Confirm actions yourself

Open a separate PowerShell window that the agent cannot reach.

```powershell
$gj = "$env:LOCALAPPDATA\gjallarhorn\venv\Scripts\gjallarhorn.exe"
$state = "$env:LOCALAPPDATA\gjallarhorn\state"
& $gj control keygen --key "$state\review.key"
& $gj reviewer --socket \\.\pipe\gjallarhorn --key "$state\review.key"
```

Add the printed public key to `device.toml`. Set `mode` to `guard` to be asked about
every command without a rule. To be asked only about dangerous ones set it to `advise`
and use the policy under
[Confirm only dangerous commands](guardrails.md#confirm-a-live-request). Use single
quotes for the pipe name.

```toml
[reviewer]
socket_path = '\\.\pipe\gjallarhorn'
public_key = "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"
timeout = 20
```

Generate the host settings again, since they include the timeout. Only your
account and administrators can send requests through the pipe. The reviewer also
proves with its key that it is the right one before it sees a command.
[Confirm a live request](guardrails.md#confirm-a-live-request) explains the
prompts and their limits.

## Managed device

Install as above and copy the three files from your
[operator](organization-rollout.md#prepare-a-device) into the state folder. Then
sync once and create a task that repeats it. A policy is valid for one hour at
most, so the device blocks when the task stops.

```powershell
Copy-Item "$handoff\device.toml", "$handoff\device.token", "$handoff\ca.pem" $state
& $gj control sync --token-file "$state\device.token" --config "$state\device.toml"

$arguments = "--headless `"$gj`" control refresh --token-file `"$state\device.token`" --config `"$state\device.toml`""
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\conhost.exe" -Argument $arguments
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 2)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask GjallarhornRefresh -Action $action -Trigger $trigger -Settings $settings
& $gj control status --config "$state\device.toml"
```

The task runs while you are logged in. `conhost.exe --headless` keeps a window
from opening every two minutes. Check `remaining_seconds` in the status after a
few minutes. It should stay close to 3600. The command was tested, its automatic
start by the Task Scheduler was not.

**For team admins:** The server and Linux computers cannot read PowerShell. In
rules and in the cases for a proposal, write the normalized reading as described
[above](#how-powershell-commands-are-read). A case with the same mistake as its
rule passes the preview. Try each new rule on one Windows device first.

## Upgrade or remove

To upgrade, close all agent sessions, stop the task with
`Disable-ScheduledTask GjallarhornRefresh` and run the verifier from
[Install](#install) with the new package. Update the server first. Then check
with `validate` and enable the task again with `Enable-ScheduledTask`. Generate
the host settings again.

To remove Gjallarhorn, close all agent sessions and start your agent without the
settings or delete the hook entries. Stop the reviewer with Ctrl+C, otherwise Windows
keeps its files.

If you still need the audit log, copy it now. On a managed device stop the task
first. A refresh can remove delivered events from the file.

```powershell
$app = "$env:LOCALAPPDATA\gjallarhorn"
$state = "$app\state"
Disable-ScheduledTask GjallarhornRefresh  # only on a managed device
Copy-Item "$state\audit.jsonl" "$HOME\gjallarhorn-audit.jsonl"
```

**On a managed device deliver all events before you delete anything.** One refresh
sends at most 100. Repeat these commands until the refresh succeeds and the status
shows `"pending_bytes": 0`.

```powershell
$gj = "$app\venv\Scripts\gjallarhorn.exe"
& $gj control refresh --token-file "$state\device.token" --config "$state\device.toml"
& $gj control status --config "$state\device.toml"
```

If the refresh keeps failing, keep the folder and ask your operator. Undelivered
events exist only there. Afterwards remove the task and have the operator
[revoke the device](organization-rollout.md#retire-a-device).

```powershell
Unregister-ScheduledTask GjallarhornRefresh -Confirm:$false
```

The folder contains policy, keys and the audit log. Delete it.

```powershell
Remove-Item -Recurse "$env:LOCALAPPDATA\gjallarhorn"
```

The download is in `$HOME\gjallarhorn-TAG`. Git marks files there as read-only, so
delete it with `Remove-Item -Recurse -Force`. Python and the packages that uv fetched
stay in the folders that `uv python dir` and `uv cache dir` print. Other projects can
use them too.

## Speed and timeouts

A check of a PowerShell command took about half a second on the test machine,
most of it for the start of the parser. The generated settings allow 30 seconds
instead of 5, since programs start slowly on a busy Windows system.

Codex continues with the action when a hook takes too long. In a test with six
sessions at once and a limit of 5 seconds this happened. Do not shorten the
timeout. Claude Code blocks in that case, except in `observe`.
