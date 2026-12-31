# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn import bundle
from gjallarhorn.client import Client, activate
from gjallarhorn.local import Config, validation_hint
from gjallarhorn.policy import Mode

POLICY = (Path(__file__).parents[1] / "examples/team-a.toml").read_text()

REPLACE = "gjallarhorn.windows.replace" if sys.platform == "win32" else "os.replace"


@pytest.fixture
def signed(tmp_path):
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw().hex()
    trust = bundle.Trust("pilot", "A", "test", pub)
    config = Config(Mode.ENFORCE, tmp_path / "policy.json", tmp_path / "audit.jsonl", trust)
    data = {
        "organization": "pilot",
        "team": "A",
        "device": "test",
        "generation": 1,
        "revision": "A1",
        "policy": POLICY,
    }
    return key, config, data


def test_expired_fails_closed_but_can_be_refreshed(signed, monkeypatch):
    key, config, data = signed
    now = 1000
    monkeypatch.setattr(bundle.time, "time", lambda: now)
    first = bundle.issue(key, data)
    activate(config, first)
    now += bundle.LIFETIME - 1
    assert config.load_policy().revision == "A1"
    now += 1
    with pytest.raises(ValueError, match="Expired") as error:
        config.load_policy()
    assert validation_hint(error.value).startswith("assignment_time: ")
    activate(config, bundle.issue(key, data))
    assert config.load_policy().revision == "A1"


@pytest.mark.parametrize("field", ["organization", "team", "device"])
def test_correct_key_wrong_scope(signed, field):
    key, config, data = signed
    with pytest.raises(ValueError, match="scope"):
        activate(config, bundle.issue(key, {**data, field: "other"}))


def test_wrong_key_and_signature_corruption(signed):
    key, config, data = signed
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    with pytest.raises(ValueError, match="signature"):
        activate(
            replace(config, trust=replace(config.trust, public_key=other)), bundle.issue(key, data)
        )
    envelope = bundle.issue(key, data)
    envelope["payload"]["generation"] = 99
    with pytest.raises(ValueError, match="signature"):
        activate(config, envelope)
    assert not config.policy.exists()


def test_interrupted_activation_preserves_last_good_snapshot(signed, monkeypatch):
    key, config, data = signed
    activate(config, bundle.issue(key, data))
    before = config.policy.read_bytes()

    def interrupted(*args):
        raise OSError("no space")

    monkeypatch.setattr(REPLACE, interrupted)
    with pytest.raises(OSError):
        activate(config, bundle.issue(key, dict(data, generation=2)))
    assert config.policy.read_bytes() == before
    assert len(list(config.policy.parent.iterdir())) == 3


def test_same_generation_cannot_change_policy(signed):
    key, config, data = signed
    activate(config, bundle.issue(key, data))
    with pytest.raises(ValueError, match="conflicting"):
        activate(config, bundle.issue(key, dict(data, policy=POLICY.replace("allow", "deny"))))


def test_future_bundle_rejected(signed, monkeypatch):
    key, config, data = signed
    envelope = bundle.issue(key, data)
    monkeypatch.setattr(bundle.time, "time", lambda: envelope["payload"]["issued"] - 31)
    with pytest.raises(ValueError, match="assignment"):
        activate(config, envelope)


@pytest.mark.parametrize(
    "offset,cause", [(-600, "clock is slow"), (bundle.LIFETIME + 600, "clock is fast")]
)
def test_sync_names_a_wrong_device_clock(signed, tmp_path, monkeypatch, capsys, offset, cause):
    from gjallarhorn.control import main

    key, config, data = signed
    path = tmp_path / "device.toml"
    path.write_text(
        'mode="enforce"\npolicy="policy.json"\naudit="audit.jsonl"\n[managed]\n'
        'organization="pilot"\nteam="A"\ndevice="test"\n'
        f'public_key="{config.trust.public_key}"\n'
    )
    token = tmp_path / "device.token"
    token.write_text("x" * 43)
    token.chmod(0o600)
    envelope = bundle.issue(key, data)
    monkeypatch.setattr(Client, "request", lambda *args, **kwargs: envelope)
    monkeypatch.setattr(bundle.time, "time", lambda: envelope["payload"]["issued"] + offset)
    args = ["--url", "http://127.0.0.1:1", "--config", str(path), "--token-file", str(token)]
    assert main(["sync", *args]) == 1
    error = capsys.readouterr().err
    assert cause in error and "ValueError" not in error
    assert not config.policy.exists()


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org",
        "https://x@invalid.example",
        "https://example.org/url",
        "ftp://localhost",
    ],
)
def test_no_cleartext_or_ambiguous_origins(url):
    with pytest.raises(ValueError):
        Client(url, "unused")


def test_incremental_retries_and_rotation(signed, monkeypatch):
    from gjallarhorn.cli import run_hook
    from gjallarhorn.client import upload

    key, config, data = signed
    activate(config, bundle.issue(key, data))
    monkeypatch.setattr(Config, "load", lambda _: config)

    def attempt():
        run_hook(Path("test"), (Path(__file__).parents[1] / "examples/status.json").read_bytes())

    client = Client("http://127.0.0.1:8000", "unused")
    seen = set()

    def receive(method, path, body):
        if len(seen) == 1:
            raise OSError("Network interruption")
        seen.add(body["request_id"])
        return body

    for _ in range(3):
        attempt()
    monkeypatch.setattr(client, "receipt", receive)
    with pytest.raises(OSError):
        upload(client, config, incremental=True)
    assert len(seen) == 1
    monkeypatch.setattr(client, "receipt", lambda method, path, body: body)
    assert upload(client, config, incremental=True) == 2
    assert upload(client, config, incremental=True) == 0
    attempt()
    assert upload(client, config, incremental=True) == 1
    config.audit.write_bytes(b"")
    for _ in range(4):
        attempt()
    assert upload(client, config, incremental=True) == 4
    config.audit.rename(config.audit.with_suffix(".old"))
    attempt()
    assert upload(client, config, incremental=True) == 1
    assert upload(client, config) == 1


def test_audit_boundary_rejects_extra_fields(signed, monkeypatch):
    from gjallarhorn.client import upload

    _, config, _ = signed
    config.audit.write_bytes(b'{"command":"sensitive"}\n')
    config.audit.chmod(0o600)
    client = Client("http://127.0.0.1:8000", "unused")
    monkeypatch.setattr(client, "receipt", lambda *args: pytest.fail("Unexpected network request"))
    with pytest.raises(ValueError):
        upload(client, config, incremental=True)


def test_baseline_separate_rollback_and_release(signed):
    from gjallarhorn.policy import Bash, Verdict

    key, config, data = signed
    layer = {"generation": 1, "revision": "A1", "policy": POLICY.replace("allow", "deny")}
    original = bundle.issue(key, data)
    activate(config, original)
    activate(config, bundle.issue(key, dict(data, baseline=layer)))
    assert config.load_policy().evaluate(Bash("git status")).reason == "organization_deny"
    for stale in (
        original,
        bundle.issue(key, dict(data, generation=2)),
        bundle.issue(key, dict(data, baseline=dict(layer, policy=layer["policy"] + "\n"))),
    ):
        with pytest.raises(ValueError, match="conflicting"):
            activate(config, stale)
    release = {"generation": 2, "revision": "reset", "policy": 'revision="reset"\nrules=[]'}
    activate(config, bundle.issue(key, dict(data, baseline=release)))
    assert config.load_policy().evaluate(Bash("git status")).verdict == Verdict.ALLOW
    with pytest.raises(ValueError, match="conflicting"):
        activate(config, bundle.issue(key, dict(data, generation=2, baseline=layer)))


def test_same_generation_of_another_team_cannot_change_policy(signed):
    key, config, data = signed
    text = 'version=3\nrevision="{}"\nrules=[{{id="x",effect="{}",argv=["pwd"]}}]'

    def assign(generation, effect, revision="B1", home="A1", comment=""):
        peer = {
            "generation": generation,
            "revision": revision,
            "policy": text.format(revision, effect) + comment,
        }
        policy = text.format(home, "allow")
        activate(config, bundle.issue(key, dict(data, policy=policy, peers={"B": peer})))

    assign(7, "deny")
    assign(7, "deny")
    for effect, revision in (("allow", "B1"), ("deny", "B2")):
        with pytest.raises(ValueError, match="conflicting"):
            assign(7, effect, revision)
    with pytest.raises(ValueError, match="conflicting"):
        assign(7, "deny", comment="\n# restored")
    with pytest.raises(ValueError, match="conflicting"):
        assign(6, "deny")
    assign(8, "allow")
    assert config.snapshot().policy.memberships == (("B", 8),)


@pytest.mark.parametrize(
    "layer",
    [
        None,
        {},
        {"generation": 1, "revision": "A1", "policy": POLICY},
        {"generation": True, "revision": "A1", "policy": POLICY.replace("allow", "deny")},
        {"generation": 1, "revision": "wrong", "policy": POLICY.replace("allow", "deny")},
    ],
)
def test_bad_baseline_rejected_even_with_signature(signed, layer):
    key, config, data = signed
    with pytest.raises(ValueError):
        activate(config, bundle.issue(key, dict(data, baseline=layer)))
    assert not config.policy.exists()


def test_duplicate_or_invalid_secondary_pin_rejected(signed):
    _, config, _ = signed
    for bad in (config.trust.public_key, "", "abc", False):
        with pytest.raises(ValueError):
            replace(config.trust, next_public_key=bad)


def test_tls_configuration_requires_both_files_and_private_key(tls_files):
    from ipaddress import IPv4Address

    from gjallarhorn.control import tls_options

    root, cert, key = tls_files
    local = IPv4Address("127.0.0.1")
    other = IPv4Address("192.0.2.1")
    assert tls_options(local, None, None) == {}
    assert tls_options(other, cert, key)["ssl_certfile"] == str(cert)
    for address, certificate, private in (
        (other, None, None),
        (local, cert, None),
        (local, None, key),
    ):
        with pytest.raises(ValueError):
            tls_options(address, certificate, private)
    key.chmod(0o644)
    with pytest.raises(PermissionError):
        tls_options(other, cert, key)
    with pytest.raises(ValueError):
        Client("http://127.0.0.1", "unused", ca_file=root)


def test_origin_uses_effective_port_for_plan_and_cursor():
    assert Client("https://HOST/", "").origin == Client("https://host:443", "").origin
    assert Client("https://[::1]", "").origin == "https://[::1]:443"
    assert Client("http://127.0.0.1", "").origin == "http://127.0.0.1:80"
    assert Client("https://host:444", "").origin != Client("https://host", "").origin
    with pytest.raises(ValueError):
        Client("https://host:0", "")


def test_client_authentication(tls_files):
    import ssl
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from gjallarhorn.client import Client

    root, cert, key = tls_files
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(cafile=root)
    ctx.verify_mode = ssl.CERT_REQUIRED

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"authenticated":true}')

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            url = f"https://127.0.0.1:{server.server_port}"
            with pytest.raises(OSError):
                Client(url, "client", ca_file=root).request("GET", "/")
            assert Client(url, "client", ca_file=root, client_cert=cert, client_key=key).request(
                "GET", "/"
            )["authenticated"]
            with pytest.raises(ValueError):
                Client(url, "client", client_cert=cert)
            with pytest.raises(ValueError):
                Client("http://127.0.0.1", "client", client_cert=cert, client_key=key)
        finally:
            server.shutdown()
            worker.join()


def test_receipt_requires_fresh_signature_for_exact_scope_path_and_body(signed):
    key, config, _ = signed
    trust = config.trust
    path = "/v1/events"
    nonce = "1" * 64
    body = {"request_id": "test", "verdict": "deny"}
    result = {"request_id": "test"}
    message = bundle.receipt_message(
        (trust.organization, trust.team, trust.device), path, nonce, body, result
    )
    envelope = {"receipt": result, "signature": key.sign(message).hex()}
    assert trust.verify_receipt(path, nonce, body, envelope) == result
    for args in [
        (path, nonce, body, result),
        (path, "2" * 64, body, envelope),
        (path, nonce, dict(body, verdict="allow"), envelope),
        (path + "/batch", nonce, body, envelope),
        (path, nonce, body, dict(envelope, receipt={})),
    ]:
        with pytest.raises(ValueError):
            trust.verify_receipt(*args)
    with pytest.raises(ValueError):
        replace(trust, device="another").verify_receipt(path, nonce, body, envelope)


@pytest.mark.parametrize("event", [b"{}", b'{"kind":"shell.exec","command":"pwd"}'])
def test_managed_observation_needs_a_verified_floor(signed, monkeypatch, event):
    from gjallarhorn.hook import assess

    key, config, data = signed
    config = replace(config, mode=Mode.OBSERVE)
    monkeypatch.setattr(Config, "load", lambda _: config)

    def attempt():
        return assess(Path("test"), event, source="action_json")["response"]

    assert attempt() == "block"
    activate(config, bundle.issue(key, data))
    assert attempt() == "continue"
    config.policy.write_bytes(b"{}")
    assert attempt() == "block"


def test_restore_of_older_cache_does_not_restore_authority(signed):
    key, config, data = signed
    original = bundle.issue(key, data)
    activate(config, original)
    newer = bundle.issue(key, dict(data, generation=2))
    activate(config, newer)
    config.policy.write_bytes(bundle.encoded(original))
    with pytest.raises(ValueError, match="outside sync"):
        config.load_policy()
    config.policy.unlink()
    with pytest.raises(ValueError, match="Stale"):
        activate(config, original)
    activate(config, newer)
    assert config.snapshot().generation == 2
    config.policy_floor.unlink()
    with pytest.raises(ValueError, match="Missing assignment floor"):
        config.load_policy()


def test_hook_between_the_two_replacements_of_a_sync(signed, monkeypatch):
    from gjallarhorn import local

    key, config, data = signed
    activate(config, bundle.issue(key, data))
    newer = bundle.encoded(bundle.issue(key, dict(data, generation=2)))
    # The sync has replaced the floor. The policy follows while the hook waits.
    config.policy_floor.write_bytes(newer)
    monkeypatch.setattr(local.time, "sleep", lambda _: config.policy.write_bytes(newer))
    assert config.snapshot().generation == 2


@pytest.mark.parametrize("size", [255, 256, 257, 2000, 4096, 4097])
def test_large_organization_personal_assignment(signed, size):
    import json

    key, config, data = signed
    keys = [Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex() for _ in range(size)]
    raw = 'version=3\nrevision="org"\nrules=[]\npersonal_review=true\nreviewer_keys=' + json.dumps(
        keys
    )
    data.update(
        baseline={"generation": 1, "revision": "org", "policy": raw}, assigned_reviewers=[keys[-1]]
    )
    envelope = bundle.issue(key, data)
    assert len(bundle.encoded(envelope)) < 1024 * 1024
    if size > 4096:
        with pytest.raises(ValueError, match="Invalid reviewer keys"):
            activate(config, envelope)
        return
    activate(config, envelope)
    assert config.load_policy().baseline.reviewer_keys == (keys[-1],)
    with pytest.raises(ValueError, match="assignment"):
        config.trust.verify(bundle.issue(key, {**data, "assigned_reviewers": ["f" * 64]}))


@pytest.mark.parametrize("bad", [bytes(32), bytes([1]) + bytes(31), bytes([255]) * 32])
def test_review_key_rejects_invalid_points(bad):
    from gjallarhorn.policy import Policy

    policy = f'version=3\nrevision="keys"\nrules=[]\nreviewer_keys=["{bad.hex()}"]'
    with pytest.raises(ValueError, match="Invalid Ed25519"):
        Policy.parse(policy.encode(), deny_only=True)


@pytest.mark.parametrize("minimum", ['minimum_mode="guard"', 'minimum_client_version="99.0.0"'])
def test_device_status_checks_local_requirements(signed, minimum):
    from gjallarhorn.client import status

    key, config, data = signed
    config = replace(config, mode=Mode.OBSERVE)
    data["baseline"] = {
        "generation": 1,
        "revision": "org",
        "policy": f'version=3\nrevision="org"\nrules=[]\n{minimum}',
    }
    activate(config, bundle.issue(key, data))
    report = status(config, "https://example.org")
    assert not report["ok"] and report["policy"]["status"] != "valid"


@pytest.mark.parametrize(
    "requirement,error",
    [
        ("mode", "."),
        ("installation", "Missing installation trust"),
        ("manifest", "Untrusted installation"),
    ],
)
def test_login_sync_checks_device_before_install(signed, monkeypatch, requirement, error):
    from gjallarhorn.activation import login_sync
    from gjallarhorn.integrity import _signed_bytes, _validate

    key, config, data = signed
    activate(config, bundle.issue(key, data))
    root = config.policy.parent
    plan = root / "login.toml"
    plan.write_text('[registrations]\nclaude="hooks.json"')
    trusted, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    signer = trusted.public_key().public_bytes_raw().hex()
    pinned = f'audit_chain=true\nintegrity_manifest="signed"\nintegrity_signer="{signer}"\n'
    if requirement == "manifest":
        # Everything is valid except for the key that signed it.
        names = [str(root / name) for name in ("device.toml", "hooks.json")]
        payload = {
            "format": "gjallarhorn-installation-v1",
            "files": dict.fromkeys(names, "00" * 32),
            "registrations": names[1:],
        }
        assert _validate(payload)
        signature = other.sign(_signed_bytes(payload)).hex()
        (root / "signed").write_text(json.dumps({"payload": payload, "signature": signature}))
    (root / "device.toml").write_text(f'''{pinned if requirement == "manifest" else ""}
mode="observe"
policy="policy.json"
audit="audit.jsonl"
[managed]
organization="pilot"
team="A"
device="test"
public_key="{config.trust.public_key}"
[managed.endpoint]
url="https://example.org"
token_file="device.token"
ca_file="ca.pem"
''')
    monkeypatch.setattr("gjallarhorn.control._credential", lambda *_: "unused")
    monkeypatch.setattr("ssl.create_default_context", lambda **kwargs: None)
    data["baseline"] = {
        "generation": 1,
        "revision": "org",
        "policy": 'version=3\nrevision="org"\nrules=[]\n'
        + (
            'minimum_mode="guard"'
            if requirement == "mode"
            else f'[installation]\nsigner="{signer}"'
        ),
    }
    calls = []
    monkeypatch.setattr(
        Client,
        "request",
        lambda self, method, *args: calls.append(method) or bundle.issue(key, data),
    )
    with pytest.raises(ValueError, match=error):
        login_sync(plan)
    assert calls == ["GET"]
    assert config.snapshot().policy.baseline is None


@pytest.fixture
def enrolled(signed, monkeypatch):
    key, config, data = signed
    activate(config, bundle.issue(key, data))
    root = config.policy.parent
    (root / "device.toml").write_text(f"""mode="observe"
policy="policy.json"
audit="audit.jsonl"
audit_chain=true
[managed]
organization="pilot"
team="A"
device="test"
public_key="{config.trust.public_key}"
[managed.endpoint]
url="https://example.org"
token_file="device.token"
ca_file="ca.pem"
""")
    monkeypatch.setattr("gjallarhorn.control._credential", lambda *_: "unused")
    monkeypatch.setattr("ssl.create_default_context", lambda **kwargs: None)
    monkeypatch.setattr(Client, "request", lambda *_: bundle.issue(key, data))
    return root


def register(root, output, *also):
    from argparse import Namespace

    from gjallarhorn.activation import activate

    return activate(
        Namespace(
            host="claude",
            config=root / "device.toml",
            output=output,
            also=also,
            profile="minimal",
            tool=[],
        )
    )


@pytest.mark.parametrize(
    "name", ["audit.jsonl", "audit.jsonl.head", "audit.jsonl.guard", "ca.pem", "sub/../audit.jsonl"]
)
def test_registration_never_takes_a_device_file(enrolled, name):
    (enrolled / "sub").mkdir(mode=0o700)
    with pytest.raises(ValueError, match="device configuration or its state"):
        register(enrolled, enrolled / name)
    assert not (enrolled / name).exists()


@pytest.mark.skipif(sys.platform == "win32", reason="Unix sockets")
@pytest.mark.parametrize("name", ["review.sock", "parser.sock"])
def test_registration_never_takes_a_socket(enrolled, name):
    pytest.importorskip("pydantic")
    path = enrolled / "device.toml"
    key = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    path.write_text(
        f'shell_parser_socket="{enrolled}/parser.sock"\n{path.read_text()}'
        f'[reviewer]\nsocket_path="{enrolled}/review.sock"\npublic_key="{key}"\n'
    )
    with pytest.raises(ValueError, match="device configuration or its state"):
        register(enrolled, enrolled / name)
    assert not (enrolled / name).exists()


def test_two_hosts_cannot_share_one_file(enrolled):
    (enrolled / "sub").mkdir(mode=0o700)
    with pytest.raises(ValueError, match="distinct"):
        register(enrolled, enrolled / "hooks.json", f"codex={enrolled}/sub/../hooks.json")
    assert not (enrolled / "hooks.json").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_identical_registration_needs_no_write_access(enrolled):
    managed = enrolled / "managed"
    managed.mkdir(mode=0o700)
    assert register(enrolled, managed / "hooks.json")["created"]
    managed.chmod(0o500)
    try:
        assert not register(enrolled, managed / "hooks.json")["created"]
    finally:
        managed.chmod(0o700)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_names_that_a_mac_does_not_distinguish(enrolled, monkeypatch):
    from types import SimpleNamespace

    from gjallarhorn import local

    if sys.platform == "win32":
        pytest.skip("Windows paths ignore case")
    monkeypatch.setattr(local, "sys", SimpleNamespace(platform="darwin"))
    with pytest.raises(ValueError, match="distinct"):
        register(enrolled, enrolled / "Hooks.json", f"codex={enrolled}/hooks.json")
    audit = local.Config.load(enrolled / "device.toml").audit
    with pytest.raises(ValueError, match="device configuration or its state"):
        register(enrolled, audit.with_name(audit.name.upper()))


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX")
def test_an_unwritable_second_folder_leaves_nothing_behind(enrolled):
    if not os.getuid():
        pytest.skip("root writes everywhere")
    managed = enrolled / "managed"
    managed.mkdir(mode=0o500)
    with pytest.raises(PermissionError):
        register(enrolled, enrolled / "hooks.json", f"codex={managed}/hooks.json")
    assert not (enrolled / "hooks.json").exists()


def test_activation_tries_every_folder_before_the_first_registration(enrolled, monkeypatch):
    from gjallarhorn import activation

    # On Windows, only an attempt shows whether an access list permits a new file.
    monkeypatch.setattr("os.access", lambda *_, **__: True)
    create = activation.tempfile.TemporaryFile

    def refuse(*args, dir, **options):
        if dir.name == "managed":
            raise PermissionError("denied")
        return create(*args, dir=dir, **options)

    monkeypatch.setattr(activation.tempfile, "TemporaryFile", refuse)
    (enrolled / "managed").mkdir(mode=0o700)
    with pytest.raises(PermissionError):
        register(enrolled, enrolled / "hooks.json", f"codex={enrolled}/managed/hooks.json")
    assert not (enrolled / "hooks.json").exists()


def test_login_sync_names_the_plan_setting(enrolled, capsys):
    from gjallarhorn.activation import login_sync

    plan = enrolled / "login.toml"
    plan.write_text('[registrations]\nclaude="hooks.json"')
    assert login_sync(plan)["created"]
    error = capsys.readouterr().err
    assert 'claude_profile = "standard"' in error and "--profile" not in error


def test_validate_counts_classes(signed, monkeypatch, capsys):
    from gjallarhorn import cli
    from gjallarhorn.policy import Policy

    _, config, _ = signed
    raw = b'version=3\nrevision="org"\nrules=[]\n[classes]\n"file.ssh"="deny"\n"cluster.namespace"="deny"'
    policy = replace(Policy.parse(raw), baseline=Policy.parse(raw, deny_only=True))
    monkeypatch.setattr(Config, "load", lambda path: config)
    monkeypatch.setattr(Config, "load_policy", lambda self: policy)
    monkeypatch.setattr(sys, "argv", ["gjallarhorn", "validate", "--config", str(config.policy)])
    assert cli.main() == 0
    out = capsys.readouterr().out
    assert "2 rules" in out and "2 denials" in out


def test_compatibility_hints():
    from gjallarhorn.client_version import UpgradeRequired
    from gjallarhorn.policy import MinimumError

    assert "minimum_mode" in validation_hint(MinimumError())
    assert "upgrade_required" in validation_hint(UpgradeRequired())
