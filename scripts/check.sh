#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
# Run from a checkout. All built artifacts and wheel checks use a disposable directory.
set -euo pipefail
cd "$(dirname "$0")/.."
uv sync --locked --extra server
venv=${UV_PROJECT_ENVIRONMENT:-.venv}
ruff=("$venv/bin/ruff")
if [[ -e /etc/NIXOS && -x "$venv/bin/ruff" ]] && command -v readelf >/dev/null; then
    # The manylinux executable expects a conventional dynamic loader path.
    loader=$(readelf -l "$BASH" | sed -n 's/.*interpreter: \(.*\)\]/\1/p')
    if [[ -x "$loader" ]]; then ruff=("$loader" "$venv/bin/ruff"); fi
fi
"${ruff[@]}" check
"${ruff[@]}" format --check
"$venv/bin/mypy" src/gjallarhorn scripts
"$venv/bin/pytest" -q
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
uv build --out-dir "$tmp"
uv venv --python "$venv/bin/python" "$tmp/standalone"
uv pip install --no-deps --python "$tmp/standalone/bin/python" "$tmp"/*.whl
"$tmp/standalone/bin/gjallarhorn" validate --config "$PWD/examples/local.toml"
"$venv/bin/python" - "$tmp" <<'PY'
import sys
from pathlib import Path
from zipfile import ZipFile

with ZipFile(next(Path(sys.argv[1]).glob("*.whl"))) as wheel:
    for asset in ("dashboard.html","organization.html","review.html","dashboard.css","console.js","console.css","console.html"):
        assert wheel.read("gjallarhorn/"+asset) == Path("src/gjallarhorn",asset).read_bytes()
    for migration in Path("src/gjallarhorn/server").glob("*.sql"):
        assert wheel.read(str(migration.relative_to("src"))) == migration.read_bytes()
PY
