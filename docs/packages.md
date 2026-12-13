# Private review packages

Run the following command from a trusted checkout using the pilot version
of uv (tested with 0.13.10).

```sh
.venv/bin/python scripts/package.py
```

The script exports the current Git commit into a temporary directory.
Local modifications, untracked files, Git history and working credentials
are outside that build input. It builds the source distribution and Python
wheel twice and compares the SHA-256 digests. Both builds use the same
host and toolchain. This checks local repeatability without establishing
cross-platform reproducibility.

The script prints the location of a new private directory under `dist/`.
It neither tags a release nor publishes a package. Use the directory whose
`build.json` identifies the commit under review. Multiple pilot commits may
share the same experimental version string.

| File | Use |
| --- | --- |
| `build.json` | Git commit, lockfile digest, uv version, package hashes and component counts |
| `*.whl` | Python package for the CLI and optional server |
| `*.tar.gz` | Python source distribution |
| `*.cdx.json` | CycloneDX 1.5 dependency inventory for each installation profile |
| `*.requirements.txt` | Locked third-party dependencies and hashes for managed or server installations |
| `SHA256SUMS` | Checksums for these artifacts |

The inventories come from uv's experimental lockfile export. They can
include platform-specific packages that will be skipped on a particular
machine. They exclude the base image, Python interpreter and OS packages.
Review third-party licensing, notices and provenance separately. Timestamps
and serial numbers in the inventories change across exports.

From the selected directory, verify the checksums. For a server review use
an empty virtual environment and the matching requirements file. Use
`managed.requirements.txt` instead for a managed client, or omit the
requirements step for standalone use.

```sh
sha256sum --check SHA256SUMS
uv venv --python 3.14 .review
uv pip install --python .review/bin/python --require-hashes -r server.requirements.txt
uv pip install --python .review/bin/python --no-deps ./*.whl
.review/bin/gjallarhorn control --help
```

The checksums detect accidental changes. They are unsigned. Confirm the
commit and package digests through a trusted channel before installation.
