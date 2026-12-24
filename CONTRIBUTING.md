# Contributing

For suspected vulnerabilities, follow the [private reporting instructions](SECURITY.md).

Fork [gyllir/gjallarhorn](https://github.com/gyllir/gjallarhorn), create a
branch in your fork and open a pull request against `main`. Describe the
problem, the expected behavior and how you tested the change. Use synthetic
examples and keep credentials, real commands and audit records out of reports.

Run [the checks](#development) before submitting. Changes to `main` go
through a pull request and the Python 3.13 and 3.14 checks. Submit contributions under MPL-2.0.

## Development

Run `scripts/check.sh` from the checkout. It installs the locked server
and test dependencies, checks formatting, lint and types, runs tests, builds the
package, verifies the migration is in the wheel and validates a standalone
install without dependencies. On NixOS select an available interpreter
with `UV_PYTHON=$(command -v python3) scripts/check.sh`.

For the PostgreSQL tests, follow the
[Docker prerequisites](docs/managed-pilot.md#run-the-acceptance-test) and
run `GJALLARHORN_POSTGRES_TEST=1 scripts/check.sh`. The pull request
workflow runs this variant for both Python versions. The Python 3.14 job
also runs [three browser exercises](docs/team-console.md) for team administration, model routing and incident review with Chromium,
the locked Playwright test dependency and disposable PostgreSQL databases.
Run them locally with `npm --prefix scripts ci --ignore-scripts` followed
by `scripts/check-browser.sh`. Node and Playwright are development tools.

The optional `.venv/bin/python scripts/host_probe.py` exercise uses an
installed Claude Code CLI, a fresh temporary home and a scripted Messages
endpoint on loopback. It runs one fixed marker command in disposable
directories and checks the result independently of hook output. No API key
or live model is needed. See [host checks](docs/action-contract.md#host-checks)
for the reference version and limitations.

The [documentation index](docs/README.md) lists all guides. Update the
[reference](docs/reference.md) with every new setting, class or reason code. A
test compares it with the code. Add user-visible changes to the
[changelog](CHANGELOG.md).
