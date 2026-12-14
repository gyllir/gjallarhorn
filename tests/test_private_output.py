# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Private operator files must survive failure without disclosing credentials."""

import os
import stat

import pytest

from gjallarhorn.control import _credential, _write


@pytest.mark.parametrize("data", [b"", b" \n", b"secret\nsecond", b"secret\x00", b"x" * 16387])
def test_bad_credential_rejected_without_printing(tmp_path, data, capsys):
    target = tmp_path / "device.token"
    target.write_bytes(data)
    target.chmod(0o600)
    with pytest.raises(ValueError) as error:
        _credential(target)
    assert "secret" not in str(error.value)
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("failure", ["short", "file", "directory"])
def test_failed_operator_write_removes_its_incomplete_file(tmp_path, monkeypatch, failure):
    target = tmp_path / "private"
    write, sync = os.write, os.fsync

    def short(fd, raw):
        if raw == b"private-test-value":
            return write(fd, raw[:2])
        return write(fd, raw)

    def interrupted(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode) == (failure == "directory"):
            raise OSError("flush interrupted")
        return sync(fd)

    with monkeypatch.context() as patch:
        if failure == "short":
            patch.setattr(os, "write", short)
        else:
            patch.setattr(os, "fsync", interrupted)
        with pytest.raises(OSError):
            _write(target, "private-test-value")
    assert not target.exists()
    _write(target, "replacement")
    assert _credential(target) == "replacement"


def test_cleanup_preserves_a_replaced_output(tmp_path, monkeypatch):
    target = tmp_path / "private"
    replacement = tmp_path / "replacement"
    replacement.write_text("separate output")

    def exchange(fd):
        os.replace(replacement, target)
        raise OSError("flush interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", exchange)
        with pytest.raises(OSError):
            _write(target, "private-test-value")
    assert target.read_text() == "separate output"
