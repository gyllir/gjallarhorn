#!/usr/bin/env bash
# Local validation only. No cluster credentials or registry push.
set -euo pipefail
cd "$(dirname "$0")/.."
chart=deploy/helm/gjallarhorn
export KUBECONFIG=/dev/null
helm lint --strict "$chart"
for variant in default federated; do
    options=()
    if [[ "$variant" == federated ]]; then
        options=(--set federationConfigMap=pilot-federation --set databaseCaConfigMap=pilot-database-ca --set 'imagePullSecrets[0].name=registry')
    fi
    helm template pilot "$chart" "${options[@]}" |
        kubeconform -strict -summary -kubernetes-version 1.35.0
done
if [[ "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" != unix://* ||
      "${DOCKER_HOST:-unix:///var/run/docker.sock}" != unix://* ]]; then
    echo "Expected a local Docker daemon" >&2
    exit 1
fi
docker build --builder default --tag gjallarhorn:pilot-local .
uv sync --locked --extra server
GJALLARHORN_POSTGRES_TEST=1 GJALLARHORN_IMAGE_TEST=1 \
    "${UV_PROJECT_ENVIRONMENT:-.venv}/bin/pytest" -q tests/managed/test_image.py::test_read_only_server_image
