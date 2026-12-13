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
