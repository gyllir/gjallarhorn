# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Optional local CTAP2 ceremony with a separately provisioned ES256 public key."""

import hashlib
import os
import secrets
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.cose import ES256
from fido2.server import Fido2Server, reject_cross_origin
from fido2.webauthn import (
    AttestedCredentialData,
    AuthenticationResponse,
    AuthenticatorAssertionResponse,
    AuthenticatorData,
    CollectedClientData,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    UserVerificationRequirement,
)

from .local import private_file

RP = "gjallarhorn.invalid"
ORIGIN = "https://" + RP
UV = UserVerificationRequirement.REQUIRED


def _server():
    service = Fido2Server(
        PublicKeyCredentialRpEntity(id=RP, name="Gjallarhorn"),
        verify_origin=lambda origin: origin == ORIGIN,
        verify_top_origin=reject_cross_origin,
    )
    service.allowed_algorithms = [a for a in service.allowed_algorithms if a.alg == ES256.ALGORITHM]
    return service


def challenge(message: bytes) -> bytes:
    return hashlib.sha256(b"gjallarhorn:factor:v1\0" + message).digest()


def _credential(data: AttestedCredentialData) -> str:
    if not isinstance(data.public_key, ES256):
        raise TypeError("Expected ES256")
    key = ec.EllipticCurvePublicNumbers(
        int.from_bytes(data.public_key[-2]), int.from_bytes(data.public_key[-3]), ec.SECP256R1()
    ).public_key()
    return key.public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()


def verify(proof: str, message: bytes, pin: str):
    # The credential handle stays local. Select the key by its public point.
    if len(proof) > 288 or not proof.startswith(pin) or len(pin) != 66:
        raise ValueError("Wrong security key")
    point = bytes.fromhex(pin)
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    credential = AttestedCredentialData.create(bytes(16), point, ES256.from_cryptography_key(key))
    server = _server()
    nonce = challenge(message)
    _, state = server.authenticate_begin([credential], user_verification=UV, challenge=nonce)
    data = CollectedClientData.create(
        type=CollectedClientData.TYPE.GET, origin=ORIGIN, challenge=nonce
    )
    raw = bytes.fromhex(proof[66:])
    if len(raw) < 45 or raw.hex() != proof[66:] or raw[32] & 0xC0:
        raise ValueError("Invalid security key data")
    response = AuthenticationResponse(
        raw_id=point,
        response=AuthenticatorAssertionResponse(
            client_data=data, authenticator_data=AuthenticatorData(raw[:37]), signature=raw[37:]
        ),
    )
    server.authenticate_complete(state, [credential], response)


class _Interaction(UserInteraction):
    def __init__(self, expires: float | None = None):
        self.expires = expires

    def prompt_up(self):
        print("Touch your security key.", file=sys.stderr, flush=True)

    def request_pin(self, permissions, rp_id):
        from getpass import getpass

        if not sys.stdin.isatty() or rp_id != RP:
            raise ValueError("Private terminal required")
        prompt = "Security key PIN: "
        if self.expires is None:
            return getpass(prompt)
        deadline = time.monotonic() + self.expires - time.time()
        if sys.platform == "win32":
            from . import windows

            windows.discard_input()
            print(prompt, end="", file=sys.stderr, flush=True)
            return windows.read_line(deadline, echo=False)
        import termios

        from .confirmation import _terminal_prompt

        saved = termios.tcgetattr(sys.stdin)
        hidden = saved.copy()
        hidden[3] = (saved[3] | termios.ICANON) & ~termios.ECHO
        try:
            termios.tcsetattr(sys.stdin, termios.TCSAFLUSH, hidden)
            return _terminal_prompt(deadline)(prompt)
        finally:
            termios.tcsetattr(sys.stdin, termios.TCSAFLUSH, saved)
            print(file=sys.stderr, flush=True)


def _client(device, expires=None):
    return Fido2Client(
        device, DefaultClientDataCollector(ORIGIN), user_interaction=_Interaction(expires)
    )


def _device():
    from fido2.hid import CtapHidDevice

    devices = iter(CtapHidDevice.list_devices())
    device = next(devices, None)
    if device is None:
        raise ValueError("Connect a security key")
    other = next(devices, None)
    if other is not None:
        device.close()
        other.close()
        raise ValueError("Connect only the intended key")
    return device


def register(path: Path) -> str:
    if not sys.stdin.isatty() or path.exists():
        raise ValueError("Use a private terminal and a new credential path")
    server = _server()
    options, state = server.register_begin(
        PublicKeyCredentialUserEntity(id=secrets.token_bytes(32), name="Gjallarhorn review"),
        user_verification=UV,
    )
    with _device() as device:
        response = _client(device).make_credential(options.public_key)
    data = server.register_complete(state, response).credential_data
    if data is None:
        raise ValueError("Missing security key registration")
    pin = _credential(data)
    with private_file(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY) as fd:
        try:
            if os.write(fd, data) != len(data):
                raise OSError("Short credential write")
            os.fsync(fd)
        except OSError:
            # Nobody has seen the public key yet. Free the path for the next attempt.
            if os.path.samestat(path.lstat(), os.fstat(fd)):
                path.unlink()
            raise
    return pin


def sign(path: Path, message: bytes, pin: str, expires: float) -> str:
    with private_file(path, os.O_RDONLY) as fd:
        data = AttestedCredentialData(os.read(fd, 4096))
    if _credential(data) != pin or expires <= time.time():
        raise ValueError("Unexpected key or expired review")
    options, _ = _server().authenticate_begin(
        [data], user_verification=UV, challenge=challenge(message)
    )
    cancel = threading.Event()
    timer = threading.Timer(max(0, expires - time.time()), cancel.set)
    timer.start()
    try:
        with _device() as device:
            result = (
                _client(device, expires)
                .get_assertion(options.public_key, event=cancel)
                .get_response(0)
            )
    finally:
        timer.cancel()
    proof = pin + result.response.authenticator_data.hex() + result.response.signature.hex()
    verify(proof, message, pin)
    if expires <= time.time():
        raise TimeoutError
    return proof
