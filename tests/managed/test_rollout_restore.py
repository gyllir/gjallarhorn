# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Reconcile a restored canary against an independently saved abort decision."""

import pytest

pytest.importorskip("psycopg")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.client import Client
from gjallarhorn.planning import state_digest
from gjallarhorn.server.approvals import configure, sign
from gjallarhorn.server.impact import impact
from gjallarhorn.server.store import enroll, inventory, migrate, publish_baseline
from scripts.demo import running_server

from .support import EXAMPLES, B, Team, docker, publish


def test_restore_in_progress_canary(postgres, tmp_path):
    url, container = postgres
    source, restored = [url.rsplit("/", 1)[0] + "/" + db for db in ("trial", "recovered")]
    for db in ("trial", "recovered"):
        docker("exec", container, "createdb", "-U", "postgres", "-T", "template0", db)
    migrate(source)
    signer = Ed25519PrivateKey.generate()
    org = "rollout-restore"
    route = "/v1/teams/B"
    with running_server(source, signer) as original:
        team = Team(source, original, tmp_path, org, "B")
        enroll(source, org, "B", "other", "device")
        publish(team.admin, "B", B)
        keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        configure(
            source,
            org,
            0,
            [
                f"reviewer{i}={key.public_key().public_bytes_raw().hex()}"
                for i, key in enumerate(keys)
            ],
        )
        raw = (EXAMPLES / "organization.toml").read_bytes()
        preview = impact(source, org, raw)
        plan = preview["plan"]
        signatures = [sign(preview, plan, key) for key in keys]
        publish_baseline(source, org, raw, 0, reviewed=plan, signatures=signatures)
        state = team.admin.request("GET", route + "/policy/context")
        result = team.admin.request(
            "PUT",
            route + "/policy",
            {
                "expected_generation": 1,
                "expected_state": state_digest(state),
                "policy": (EXAMPLES / "team-b-next.toml").read_text(),
                "canary": {
                    "devices": ["client"],
                    "rollback": (EXAMPLES / "team-b-rollback.toml").read_text(),
                },
            },
        )
        action = route + "/rollout/" + result["rollout_id"]
        assert team.sync().policy.revision == "B2"
        assert team.admin.request("GET", route + "/rollout")["ready"]
        archive = inventory(source, org)
        docker(
            "exec", container, "pg_dump", "-U", "postgres", "-Fc", "-f", "/tmp/trial.dump", "trial"
        )
        # Save a separate inventory after the operator has stopped the rollout.
        team.admin.request("POST", action, {"decision": "aborted"})
        assert team.sync().policy.revision == "B3"
        reference = inventory(source, org)
    docker(
        "exec",
        container,
        "pg_restore",
        "-U",
        "postgres",
        "--no-owner",
        "--exit-on-error",
        "--single-transaction",
        "-d",
        "recovered",
        "/tmp/trial.dump",
    )
    migrate(restored)
    recovered = inventory(restored, org)
    assert recovered == archive
    assert recovered["baselines"][0]["approvals"] == signatures
    assert recovered["rollouts"][0]["decision"] is None
    assert reference["rollouts"][0]["decision"] == "aborted"
    with running_server(restored, signer) as (origin, _):
        admin = Client(origin, team.admin.token)
        device = Client(origin, team.device.token)
        # A previous installation report can still be fresh in the archive.
        assert admin.request("GET", route + "/rollout")["ready"]
        with pytest.raises(ValueError, match="conflicting"):
            device.sync(team.config)
        assert team.config.load_policy().revision == "B3"
        admin.request("POST", action, {"decision": "aborted"})
        assert inventory(restored, org) == reference
        assert device.sync(team.config).policy.revision == "B3"
        assert admin.request("GET", route + "/rollout") == {"active": False}
