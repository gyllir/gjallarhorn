# Private review packages

**Package builder.** Use a trusted Git clone with Git on PATH, Python
3.13 or 3.14 and uv (tested with 0.14.0). A source archive lacks the
commit metadata used to build the package. From the repository root,
check the commit against the approved revision and stop on any mismatch.
If you received a built package, go to [installation](install.md).

```sh
git rev-parse --verify HEAD
uv sync --locked --extra server
```

Build from that commit with the following command.

```sh
.venv/bin/python scripts/package.py
```

The script exports the current Git commit into a temporary directory.
Local modifications, untracked files, Git history and working credentials
are outside that build input. It builds the source distribution and Python
wheel twice, exports the SBOMs and requirements twice, and compares
the complete checksum manifests. Both builds use the same
host and toolchain. This checks local repeatability without establishing
cross-platform reproducibility.

For a Linux installation check, run `uv sync --locked --extra server`
with the intended Python interpreter, then run `scripts/prepare-package-cache.sh`
with registry access. A locked sync can fetch wheels by URL without caching
the index entries needed for offline resolution. The preparation step uses
hash-pinned binary packages in temporary directories for both dependency
profiles. Then run `.venv/bin/python scripts/package.py --check-install`.
The builds and
exports use the usual uv settings. The additional installation phase uses
offline mode and binary packages only. It creates a separate temporary
environment per profile, installs hash-pinned dependencies and the wheel,
checks package compatibility, validates a local configuration and imports
the relevant client and server modules. The server migration count must
match the packaged integration contract. A missing cached dependency stops
the check. The test does not run a production service or contact a model.

The script prints the location of a new private directory under `dist/`.
It neither tags a release nor publishes a package. Use the directory whose
`build.json` identifies the commit under review. Multiple pilot commits may
share the same experimental version string.

| File | Use |
| --- | --- |
| `build.json` | Contract version, Git commit, lockfile digest, uv version, package hashes, SBOM index and component counts |
| `integration.json` | [Integration contract](integration.md) with profiles, runtime assumptions, CLI and API boundaries |
| `*.whl` | Python package for the CLI and optional server |
| `*.tar.gz` | Python source distribution |
| `*.cdx.json` | CycloneDX 1.5 dependency inventory for each installation profile |
| `*.requirements.txt` | Locked third-party dependencies and hashes for managed or server installations |
| `SHA256SUMS` | Checksums for these artifacts |

## Software bill of materials

Every package includes three [CycloneDX 1.5 JSON](https://cyclonedx.org/docs/1.5/json/)
SBOMs generated from the [uv lockfile export](https://docs.astral.sh/uv/concepts/projects/export/).
Use the inventory that matches the selected installation profile.

| File | Scope |
| --- | --- |
| `standalone.cdx.json` | Gjallarhorn wheel with no third-party runtime dependency |
| `managed.cdx.json` | Wheel and locked device and team client dependencies |
| `server.cdx.json` | Wheel and locked service, operator and client dependencies |

Each root component includes the wheel SHA-256 and properties for commit,
profile, wheel filename and lockfile SHA-256. Third-party components include
package URLs and distribution references with hashes. The dependency graph
covers the profile across platform markers. A given machine will install
only the applicable subset. Counts in `build.json` exclude the root.

The build omits the optional per-run serial number and timestamp from
these three documents. Use the profile and file digest to identify a
specific inventory. Both the builder and [offline verifier](integration.md#accept-a-package)
check the root, component identities, graph reachability and distribution
hashes against the matching requirements. The verifier checks the package
contract. For separate schema validation with the CycloneDX CLI run

```sh
for profile in standalone managed server; do
  cyclonedx validate --input-version v1_5 --fail-on-errors \
    --input-file "$package/$profile.cdx.json" || exit 1
done
```

The optional `shell-check` extra is outside all three profiles. If you
install the [tree-sitter worker](policy.md#connect-a-shell-parser), create its
inventory from the reviewed checkout. Replace `managed` with `server` or omit
that option to match your installation.

```sh
uv export --locked --no-dev --extra managed --extra shell-check \
  --format cyclonedx1.5 --output-file shell-check.cdx.json
```

These SBOMs exclude the host, Python interpreter, build tools and base
image. They cannot establish vulnerability status, license compatibility
or completeness of native library coverage. Preserve evidence for the
actual target environment and review [wheel notices](#inspect-wheel-notices).

## Verify and install

For private builds, obtain the approved full commit ID and SHA256SUMS
digest independently as described in [package intake](integration.md#accept-a-package).
Local builds are unsigned. For new releases built by
[the release workflow](../.github/workflows/package.yml), use its Actions
artifact containing the package directory and detached Sigstore bundle.
Download and retain both before the artifact expires. Earlier releases
lack these attestations.

An operator can prepare an offline verifier by running
`gh attestation trusted-root > trusted_root.jsonl` on a trusted connected
machine and transferring the current roots independently. Set `tag` and
`approved_commit` from the approved release record. The installer accepts the bundle next to
the package directory. Individuals find all steps under [get a release yourself](install.md#get-a-release-yourself).
The [installation command](install.md#install-the-cli)
runs `gh attestation verify` on a private copy of SHA256SUMS and checks the
repository, package workflow, exact tag and commit against the local roots.
A missing tool, invalid attestation or timeout stops the install. For an
offline standalone installation set `UV_OFFLINE=1` and have Python and uv
available locally. Other profiles require the locked dependency wheels in
the offline cache as well. To verify only, omit both installation flags.

With either source of trust use the [verified installer](install.md#install-the-cli)
from a trusted checkout. It rejects unexpected files and verifies a private
copy before installing the one approved wheel. For a server review use
`profile=server`. Keep the bundle and verifier outside the package directory.

## Inspect wheel notices

After the locked wheels are available locally, use a trusted package
directory from `scripts/package.py`. Set `$package` to its absolute path.
Run from the checkout with an unused path for the output file.

```sh
.venv/bin/python scripts/notices.py --package "$package" --output "$package-notices.zip"
```

The script verifies the input files it reads against the local checksum
manifest. For each profile it installs the locked dependencies from the uv
cache into a temporary directory with hashes required and source builds
disabled. A missing cached wheel stops the check. It compares installed
names and versions with the exported component inventory and checks files
under `.dist-info/licenses/` against the wheel's recorded SHA-256 digests
and `License-File` declarations.

Open `inventory.json` in the output ZIP. It identifies the source commit,
interpreter and platform, the installed distributions, declared metadata
and hashes of the collected files. Review each `not_installed` entry
against the platform markers in the corresponding requirements file.
Repeat on other target platforms.

The `native_files_for_review` lists are filename matches for shared
libraries and extensions. Investigate bundled and statically linked
components separately. For example, a database driver wheel can include
several native libraries. The archive covers the declared Python wheel
files only. It cannot determine the project's license, resolve compatibility
or establish that all notices required for a release are present.

## Inventory the runtime image

For the optional [container deployment](deployment.md), inventory the
actual final image for each platform. The following reference uses a
local Docker image, [Syft](https://oss.anchore.com/docs/guides/sbom/getting-started/)
and the [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli).
Tested with Syft 1.57.2 and CycloneDX CLI 0.32.0. Use a fresh output
path outside the verified package.

```sh
python3 scripts/image_sbom.py --image gjallarhorn:pilot-local \
  --output "$package-runtime.cdx.json"
```

The script resolves the tag to a local image ID, scans the merged runtime
filesystem without starting the application, checks for Gjallarhorn,
and validates the CycloneDX 1.5 document before publishing the local
file. It reports the Docker image ID, SBOM digest and total component
count, which can include files. Inspect the root properties for the
image ID and platform. This inventory includes detected OS packages
and Python distributions. Scanner results and coverage can vary.

Record the deployment registry digest and platform separately. The local
ID is the value returned by Docker inspection. It can identify an image
index even when only one platform was scanned. Never infer coverage of
other platforms from a matching index digest. Sign or approve the image
inventory separately and repeat the scan after rebuilding an image.

## Verify a release tag

Use the [release signer](release-signers) from a trusted copy. Confirm the
Ed25519 fingerprint through an independent channel before trusting the file.
The current fingerprint is
`SHA256:mfVBhSL2VTuT8GTUr5NuGBeXzZt20B+v8PxXktqiQVA`.
In a checkout with the tag available, set `tag` to the release and
`approved_commit` to the reviewed merge commit. Then check both the signature and the target.

```sh
set -eu
: "${tag:?Set the release tag}"
git -c gpg.ssh.allowedSignersFile="$PWD/docs/release-signers" verify-tag "$tag"
test "$(git rev-parse "$tag^{commit}")" = "${approved_commit:?}"
```

The release ZIP contains the package directory and the detached attestation.
Use the same verification steps as for the Actions artifact above.
