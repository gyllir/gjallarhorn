#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
# Locked sync can fetch wheels by URL without caching the registry index.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for profile in managed server; do
    uv export --locked --no-dev --no-header --extra "$profile" --no-emit-project \
        --format requirements.txt > "$tmp/$profile.txt"
    uv pip install --python .venv/bin/python --target "$tmp/$profile" \
        --only-binary=:all: --require-hashes -r "$tmp/$profile.txt"
done
