#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
# Run only the analysis and log collection components on an isolated synthetic feed.
set -euo pipefail
cd "$(dirname "$0")/.."
image=wazuh/wazuh-manager@sha256:c5b9d21e82c26494ec48505fdc033cdd79eb76cf5b230de736c7dcbe42f1b01a
endpoint=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}
[[ "$endpoint" == unix://* ]] || exit 1
unset DOCKER_CONTEXT
export DOCKER_HOST="$endpoint"
container=$(docker run --pull=never --rm --detach --network none --entrypoint /bin/bash "$image" -c 'sleep 120')
trap 'docker rm -fv "$container" >/dev/null' EXIT
docker exec -i "$container" bash -eu <<'SETUP'
cd /var/ossec
cp -a data_tmp/exclusion/var/ossec/etc/. etc/
touch /tmp/gjallarhorn.jsonl
sed -i 's|<logall_json>no|<logall_json>yes|;0,/<ossec_config>/s|<ossec_config>|<ossec_config><localfile><location>/tmp/gjallarhorn.jsonl</location><log_format>json</log_format></localfile>|' etc/ossec.conf
bin/wazuh-analysisd
bin/wazuh-logcollector
SETUP
sleep 3
"${UV_PROJECT_ENVIRONMENT:-.venv}/bin/python" - <<'PY' | docker exec -i "$container" bash -c 'cat >> /tmp/gjallarhorn.jsonl'
import json
from datetime import UTC,datetime
from io import BytesIO
from uuid import uuid4
from gjallarhorn.siem import records
stamp=datetime.now(UTC).isoformat()
event=dict(organization="pilot",team="Demo",device="private-name",request_id=str(uuid4()),
    timestamp=stamp,source="action_json",kind="shell.exec",mode="enforce",revision="A",
    rule_id="stop",verdict="deny",reason="matched",response="block")
row={"schema":"gjallarhorn.audit.v1","event":event,"received_at":stamp}
print(json.dumps(next(records(BytesIO((json.dumps(row)+"\n").encode()),"pilot","Demo"))))
PY
for _ in {1..30}; do
  if line=$(docker exec "$container" grep -m1 gjallarhorn /var/ossec/logs/archives/archives.json 2>/dev/null); then
    "${UV_PROJECT_ENVIRONMENT:-.venv}/bin/python" -c '
import json,sys
row=json.loads(sys.stdin.read())
assert row["decoder"]["name"]=="json" and row["data"]["product"]=="gjallarhorn"
assert row["data"]["verdict"]=="deny" and "private-name" not in str(row)
print("Wazuh received and decoded a minimized denial")
' <<<"$line"
    exit 0
  fi
  sleep 1
done
docker exec "$container" tail -12 /var/ossec/logs/ossec.log
exit 1
