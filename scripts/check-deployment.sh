#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
# Local validation only. No cluster credentials or registry push.
set -euo pipefail
cd "$(dirname "$0")/.."
chart=deploy/helm/gjallarhorn
export KUBECONFIG=/dev/null
helm_bin=$(command -v "${HELM_BIN:-helm}")
case "$(readlink -f "$helm_bin")" in
    /nix/store/*-helm-0.9.0/bin/helm)
        echo "This helm is the synthesizer. Use nix shell nixpkgs#kubernetes-helm nixpkgs#kubeconform or set HELM_BIN." >&2
        exit 1
        ;;
esac
"$helm_bin" lint --strict "$chart"
for variant in default federated replicated; do
    options=()
    if [[ "$variant" != default ]]; then
        options=(--set federationConfigMap=pilot-federation --set databaseCaConfigMap=pilot-database-ca --set 'imagePullSecrets[0].name=registry')
    fi
    if [[ "$variant" == replicated ]]; then
        options+=(--set databaseCredentialsSecret=rotating-login --set mutualTLS=true --set restrictEgress=true --set-json 'egress=[{"cidr":"192.0.2.1/32","protocol":"TCP","port":5432}]' --set decisionVault=true --set specialistsOnly=true --set replicaCount=2 --set modelRegistrySecret=judge-credentials --set 'securityReaders[0].organization=pilot,securityReaders[0].team=Security,securityReaders[0].id=lead')
    fi
    rendered=$("$helm_bin" template pilot "$chart" "${options[@]}")
    grep -qx '              gjallarhorn-client: "pilot"' <<< "$rendered"
    grep -qx '              gjallarhorn-client/pilot: "true"' <<< "$rendered"
    if [[ "$variant" != default ]]; then
        grep -q 'mountPath: /federation-in' <<< "$rendered"
        grep -q '/keys/federation/federation.toml' <<< "$rendered"
        grep -q 'if not name.startswith("..")' <<< "$rendered"
    fi
    if [[ "$variant" == replicated ]]; then
        grep -q -- '--require-database-tls' <<< "$rendered"
        grep -q -- '/database-credentials/credentials.json' <<< "$rendered"
        grep -q -- '--client-ca-file' <<< "$rendered"
        grep -q -- 'probe-ca.pem' <<< "$rendered"
        grep -q -- '192.0.2.1/32' <<< "$rendered"
        grep -q -- '--specialists-only' <<< "$rendered"
        grep -q -- '--decision-vault' <<< "$rendered"
        grep -q -- '--security-reader' <<< "$rendered"
        grep -q -- '--model-registry' <<< "$rendered"
        grep -q '/keys/models/models.toml' <<< "$rendered"
        grep -qx '  replicas: 2' <<< "$rendered"
        grep -qx '    type: RollingUpdate' <<< "$rendered"
        grep -qx '      maxUnavailable: 0' <<< "$rendered"
        grep -A1 -x '          matchLabelKeys:' <<< "$rendered" | grep -qx '            - pod-template-hash'
        grep -qx '          minDomains: 2' <<< "$rendered"
        grep -qx 'kind: PodDisruptionBudget' <<< "$rendered"
    else
        if grep -Eq -- '--specialists-only|--decision-vault' <<< "$rendered"; then exit 1; fi
        grep -qx '  replicas: 1' <<< "$rendered"
        grep -qx '    type: Recreate' <<< "$rendered"
        if grep -qx 'kind: PodDisruptionBudget' <<< "$rendered"; then exit 1; fi
    fi
    kubeconform -strict -summary -kubernetes-version 1.35.0 <<< "$rendered"
done
public_hex=$(printf 'a%.0s' {1..64})
for mode in operations reports; do
    options=(--set enterprise=true --set "serviceMode=$mode")
    if [[ "$mode" == reports ]]; then options+=(--set-string "verificationKey=$public_hex"); fi
    rendered=$("$helm_bin" template pilot "$chart" "${options[@]}")
    grep -q -- '--require-database-tls' <<< "$rendered"
    grep -q -- '--specialists-only' <<< "$rendered"
    if [[ "$mode" == reports ]]; then
        grep -q -- '--verification-key' <<< "$rendered"
        if grep -q 'signer.key' <<< "$rendered"; then exit 1; fi
    else
        grep -q '/keys/signer.key' <<< "$rendered"
    fi
    kubeconform -strict -summary -kubernetes-version 1.35.0 <<< "$rendered"
done
rendered=$("$helm_bin" template pilot "$chart" --set-json eventsPerMinute=0)
grep -A1 -- '--events-per-minute' <<< "$rendered" | grep -Eq ' - "0"$'
for invalid in "enterprise=true,serviceMode=combined" serviceMode=reports "serviceMode=reports,verificationKey=$public_hex,decisionVault=true"; do
    if "$helm_bin" template pilot "$chart" --set "$invalid" >/dev/null 2>&1; then exit 1; fi
done
for count in 0 1.5 3; do
    if "$helm_bin" template pilot "$chart" --set-json "replicaCount=$count" >/dev/null 2>&1; then
        echo "Unexpected replica count accepted: $count" >&2
        exit 1
    fi
done
for invalid in \
    'mutualTLS="false"' 'egress=[{"cidr":"192.0.2.1/32","protocol":"TCP","port":5432}]' \
    'serviceMode=null' 'eventsPerMinute=null' 'eventsPerMinute=-1' 'eventsPerMinute=1000001' 'eventsPerMinute="600"' \
    'specialistOnly=true' 'resources.limts={"cpu":"1"}' 'imagePullSecrets=[{"name":"registry","extra":true}]' \
    'securityReaders=[{"organization":"pilot","team":"Security"}]' \
    'securityReaders=[{"organization":"pilot","team":"*","id":"lead"}]' \
    'securityReaders=[{"organization":"pilot","team":"Security","id":"lead","admin":true}]' \
    'securityReaders=[{"organization":"pilot","team":"A","id":"x"},{"organization":"pilot","team":"A","id":"x"}]' \
    'decisionVault="false"' 'specialistsOnly=1' 'modelRegistrySecret=true' 'modelRegistrySecret="keys/production"' 'modelRegistrySecret="keys..prod"'; do
    if error=$("$helm_bin" template pilot "$chart" --set-json "$invalid" 2>&1 >/dev/null); then
        echo "Unexpected chart setting accepted: $invalid" >&2
        exit 1
    elif ! grep -Eqi 'schema|egress rules require restrictEgress=true' <<< "$error"; then
        echo "Unexpected Helm failure for $invalid: $error" >&2
        exit 1
    fi
done
if [[ "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" != unix://* ||
      "${DOCKER_HOST:-unix:///var/run/docker.sock}" != unix://* ]]; then
    echo "Expected a local Docker daemon" >&2
    exit 1
fi
docker build --builder default --tag gjallarhorn:pilot-local .
uv sync --locked --extra server
HELM_BIN="$helm_bin" GJALLARHORN_POSTGRES_TEST=1 GJALLARHORN_IMAGE_TEST=1 \
    "${UV_PROJECT_ENVIRONMENT:-.venv}/bin/pytest" -q tests/managed/test_image.py::test_read_only_server_image
