# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Small synthetic wheel metadata. No network, package install or global inventory."""

import base64
import hashlib
import io
from importlib.metadata import distributions
from zipfile import ZipFile

import pytest

from scripts.notices import collect, normalized, verified

NOTICE = b"example review text\n"


def metadata(root):
    name = "sample_project-1.0.dist-info"
    (root / "sample").mkdir()
    (root / "sample/libexample.so.1").write_bytes(b"fixture")
    dist = root / name
    (dist / "licenses").mkdir(parents=True)
    (dist / "METADATA").write_text(
        "Metadata-Version: 2.4\nName: Sample_Project\nVersion: 1.0\n"
        "License-Expression: MIT\nLicense-File: COPYING\n"
    )
    path = dist / "licenses" / "COPYING"
    path.write_bytes(NOTICE)
    hashed = base64.urlsafe_b64encode(hashlib.sha256(NOTICE).digest()).decode().rstrip("=")
    (dist / "RECORD").write_text(
        f"{name}/licenses/COPYING,sha256={hashed},{len(NOTICE)}\nsample/libexample.so.1,,\n"
    )
    return path


def test_collect_verified_notice_and_list_native_files(tmp_path):
    metadata(tmp_path)
    (dist,) = distributions(path=[str(tmp_path)])
    with ZipFile(io.BytesIO(), "w") as archive:
        report = collect(dist, tmp_path, "server", archive)
        assert archive.read("server/sample-project/COPYING") == NOTICE
        assert report["native_files_for_review"] == ["sample/libexample.so.1"]
        assert report["license_expression"] == "MIT"
        assert report["license_files_sha256"]["COPYING"] == hashlib.sha256(NOTICE).hexdigest()


def test_refuse_modified_notice_and_inventory(tmp_path):
    notice = metadata(tmp_path)
    original = hashlib.sha256(NOTICE).hexdigest()
    assert verified(notice, original) == NOTICE
    notice.write_text("changed")
    with pytest.raises(ValueError, match="checksum"):
        verified(notice, original)
    (dist,) = distributions(path=[str(tmp_path)])
    with ZipFile(io.BytesIO(), "w") as archive, pytest.raises(ValueError, match="wheel record"):
        collect(dist, tmp_path, "server", archive)


def test_refuse_unaccounted_declaration(tmp_path):
    notice = metadata(tmp_path)
    (notice.parents[1] / "RECORD").write_text("sample/libexample.so.1,,\n")
    (dist,) = distributions(path=[str(tmp_path)])
    with ZipFile(io.BytesIO(), "w") as archive, pytest.raises(ValueError, match="license metadata"):
        collect(dist, tmp_path, "server", archive)


def test_reject_unsafe_component_name():
    with pytest.raises(ValueError):
        normalized("../invalid")
