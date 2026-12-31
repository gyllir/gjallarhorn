# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Local signed fixtures only. No HID enumeration or physical authenticator."""

import hashlib

import pytest

pytest.importorskip("fido2")
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fido2.webauthn import CollectedClientData

from gjallarhorn import factor


def fixture_proof(message, flags=5, rp=factor.RP):
    private = ec.generate_private_key(ec.SECP256R1())
    pin = private.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
    auth = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + bytes(4)
    data = CollectedClientData.create(
        type="webauthn.get", challenge=factor.challenge(message), origin=factor.ORIGIN
    )
    signature = private.sign(auth + data.hash, ec.ECDSA(hashes.SHA256()))
    return pin, pin + auth.hex() + signature.hex()


def test_assertion_binds_action_and_key():
    pin, proof = fixture_proof(b"one")
    factor.verify(proof, b"one", pin)
    with pytest.raises(ValueError):
        factor.verify(proof, b"two", pin)
    with pytest.raises(ValueError):
        factor.verify(proof, b"one", fixture_proof(b"one")[0])
    with pytest.raises(ValueError):
        factor.verify(proof[:-2], b"one", pin)


@pytest.mark.parametrize(
    "flags,rp", [(0, factor.RP), (1, factor.RP), (4, factor.RP), (5, "other.invalid")]
)
def test_presence_user_verification_and_relying_party_required(flags, rp):
    pin, proof = fixture_proof(b"one", flags, rp)
    with pytest.raises(ValueError):
        factor.verify(proof, b"one", pin)


@pytest.mark.parametrize("step", ["write", "fsync"])
def test_failed_registration_frees_the_path(tmp_path, monkeypatch, step):
    from contextlib import nullcontext
    from types import SimpleNamespace

    def full(*_):
        raise OSError("no space")

    device = SimpleNamespace(make_credential=lambda *_: None)
    server = SimpleNamespace(
        register_begin=lambda *_, **__: (SimpleNamespace(public_key=None), None),
        register_complete=lambda *_: SimpleNamespace(credential_data=b"handle"),
    )
    monkeypatch.setattr(factor.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(factor, "_server", lambda: server)
    monkeypatch.setattr(factor, "_device", lambda: nullcontext())
    monkeypatch.setattr(factor, "_client", lambda _: device)
    monkeypatch.setattr(factor, "_credential", lambda _: "pin")
    path = tmp_path / "credential"
    with monkeypatch.context() as patch:
        patch.setattr(factor.os, step, full)
        with pytest.raises(OSError, match="no space"):
            factor.register(path)
    assert not path.exists()
    assert factor.register(path) == "pin" and path.read_bytes() == b"handle"


def test_pin_deadline_restores_terminal(monkeypatch):
    import os
    import sys
    import time
    from concurrent.futures import ThreadPoolExecutor

    termios = pytest.importorskip("termios")
    master, slave = os.openpty()
    before = termios.tcgetattr(slave)
    monkeypatch.setattr("getpass.getpass", lambda *_: pytest.fail("Unbounded prompt"))
    with os.fdopen(slave, "r") as terminal, os.fdopen(master, "wb"), ThreadPoolExecutor(1) as pool:
        monkeypatch.setattr(sys, "stdin", terminal)
        interaction = factor._Interaction(time.time() + 0.1)
        future = pool.submit(interaction.request_pin, None, factor.RP)
        assert isinstance(future.exception(timeout=1), TimeoutError)
        assert termios.tcgetattr(slave) == before
