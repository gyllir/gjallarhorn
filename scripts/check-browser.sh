#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
# Synthetic sessions only. These demos dispose of their own PostgreSQL projects.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z "${CHROMIUM:-}" ]]; then
    CHROMIUM=$(command -v chromium || command -v google-chrome || true)
fi
if [[ -z "$CHROMIUM" || ! -x "$CHROMIUM" ]]; then
    echo 'Set CHROMIUM to the browser executable.' >&2
    exit 1
fi
export CHROMIUM
if [[ ! -f scripts/node_modules/playwright/package.json ]]; then
    echo 'Run npm --prefix scripts ci --ignore-scripts first.' >&2
    exit 1
fi
python="${UV_PROJECT_ENVIRONMENT:-.venv}/bin/python"
PYTHON="$python" node scripts/test-console-recovery.cjs
"$python" -m scripts.console_demo --browser-test
"$python" -m scripts.model_demo --browser-test
"$python" -m scripts.accountability_demo --browser-test
