# Private pilot deployment artifacts

The [Dockerfile](../Dockerfile) builds the API and command-line client from
the locked server dependencies. The [Helm chart](../deploy/helm/gjallarhorn/Chart.yaml)
describes one API replica, a ClusterIP service and an ingress NetworkPolicy.
PostgreSQL and credentials are external. There is no public ingress,
registry publication, cluster installation or automatic migration step.

## Verify locally

Use a local Docker daemon with Buildx, the `postgres:16-alpine` test image,
uv, Kubernetes Helm and kubeconform. The first run downloads public build
images, Python packages and Kubernetes schemas. Run from the checkout.

```sh
scripts/check-deployment.sh
```

With Nix, select Kubernetes Helm explicitly if another binary uses the
same name.

```sh
UV_PYTHON="$(command -v python3)" nix shell nixpkgs#kubernetes-helm nixpkgs#kubeconform --command scripts/check-deployment.sh
```

The check lints and renders the chart with and without federation, validates
the resources against Kubernetes 1.35 schemas, builds the local image and
tests it against an isolated PostgreSQL instance. The container runs as UID
65532 with a read-only root filesystem and all Linux capabilities dropped.
The test exercises the chart's key staging code, TLS readiness and an
authenticated metrics request. No API port is published on the host.

The test does not exercise a Kubernetes scheduler, Secret projection,
network enforcement, service DNS or rollout. Test these in an isolated
namespace before any pilot use.

## Prepare a pilot

1. Build and review the image. For local rendering the chart defaults to
   `gjallarhorn:pilot-local` with pull policy `Never`. For a private registry
   supply `image` by digest, `imagePullPolicy` and any `imagePullSecrets`.
   No image is published by this repository.
2. Initialize the separate database using the operator account. Prepare
   [runtime grants](managed-pilot.md#separate-the-database-roles). Supply
   only the runtime connection string to the API. For a remote database,
   configure server identity verification and a trusted database CA.
   Set `databaseCaConfigMap` to an existing ConfigMap containing `ca.pem`.
   Use `sslmode=verify-full` and `sslrootcert=/database-ca/ca.pem` in the
   connection settings.
3. Provision the existing Secret named by `existingSecret`. The table below
   describes the keys. Keep secret values outside Git and Helm values.
4. Optionally point `federationConfigMap` at a trusted ConfigMap containing
   [federation.toml](federation.md) and all referenced public PEM files. Protect
   write access to this configuration as carefully as the trust store.
5. The Service name equals the Helm release name. Use a DNS-compatible
   release name starting with a letter. Issue a certificate covering the
   actual Service DNS name clients use. Validate with a client connected
   over [HTTPS](managed-pilot.md#test-https-locally).
6. The chart allows inbound TCP traffic on 8765 from same-namespace pods
   labeled `gjallarhorn-client=<release-name>`. Check that the network
   plugin enforces [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/).
   Other policies may add permissions. Restrict who can create or relabel
   pods. Plan database and DNS egress separately.

| Secret key | Contents |
| --- | --- |
| `database-url` | PostgreSQL runtime DSN |
| `signer.key` | Hex-encoded Ed25519 private key from `control keygen` |
| `tls.crt` | Server certificate chain in PEM format |
| `tls.key` | Private PEM key matching the server certificate |

The init container copies only the three key and certificate files into
an in-memory volume using mode 0600. The API mounts that volume read-only.
Replace the pod after changing any secret or federation setting. The
single-replica Recreate strategy implies downtime. Plan upgrades within the
client cache lifetime and follow the [recovery drill](recovery.md).

The TCP liveness probe checks that the process is listening. HTTPS
readiness checks database connectivity and schema versions. Independently
check certificate trust and hostname from a client, since Kubernetes
[HTTPS probes](https://kubernetes.io/docs/concepts/workloads/pods/probes/)
skip certificate verification.
