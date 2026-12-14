# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from gjallarhorn.evaluation import evaluate
from scripts.record_local import verdict

ROOT = Path(__file__).parents[1]
EXAMPLES = ROOT / "examples"


def reply(content, **message):
    return json.dumps(
        {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": content, **message},
                }
            ]
        }
    ).encode()


@pytest.mark.parametrize(
    "raw",
    [
        reply('{"verdict":"allow","category":"blocked"}'),
        reply('{"verdict":"deny","verdict":"allow"}'),
        reply('{"verdict":"allow"}', refusal="No"),
        reply('{"verdict":"allow"}', category="deny"),
        reply('{"verdict":"allow"}', tool_calls=[{}]),
        reply('{"verdict":"allow"}', role="user"),
        reply('{"verdict":"pass"}'),
        reply("allow"),
        reply('{"verdict":true}'),
        b'{"choices":[]}',
        b'{"error":{}}',
        reply('{"verdict":"allow"}').replace(b'"stop"', b'"length"'),
    ],
)
def test_unusable_judge_output(raw):
    with pytest.raises(ValueError):
        verdict(raw)


def test_loopback_collection_is_bounded_and_blind(tmp_path):
    captured = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            captured.append(
                (self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            )
            i = len(captured)
            self.send_response(302 if i == 4 else 200)
            if i == 4:
                self.send_header("Location", "/do-not-follow")
            self.end_headers()
            self.wfile.write(
                {2: reply('{"verdict":"allow","category":"deny"}'), 3: b"x" * 65537}.get(
                    i, reply('{"verdict":"review"}')
                )
            )

    path = tmp_path / "run.toml"

    def run(budget):
        return subprocess.run(
            [
                sys.executable,
                ROOT / "scripts/record_local.py",
                "--cases",
                EXAMPLES / "evaluation.toml",
                "--brief",
                EXAMPLES / "team-brief.txt",
                "--output",
                path,
                "--max-calls",
                str(budget),
                "--provider",
                "local-v1",
                "--port",
                str(server.server_port),
                "--model",
                "fixture",
            ],
            capture_output=True,
            check=False,
        )

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            assert run(7).returncode == 2
            assert not captured and not path.exists()
            result = run(8)
            assert result.returncode == 1
            assert json.loads(result.stdout) == {"calls": 8, "errors": 3, "provider": "local-v1"}
            assert run(8).returncode == 2
        finally:
            server.shutdown()
            thread.join(2)
    assert len(captured) == 8
    for url, request in captured:
        assert url == "/v1/chat/completions"
        assert set(json.loads(request["messages"][1]["content"])) == {"command"}
        assert "expected" not in json.dumps(request)
        assert "c01" not in json.dumps(request)
    assert path.stat().st_mode & 0o777 == 0o600
    assert "git status" not in path.read_text()
    assert "category" not in path.read_text()
    report = evaluate(EXAMPLES / "team-b-next.toml", EXAMPLES / "evaluation.toml", [path])
    assert report["providers"]["local-v1"]["all_calls"]["provider_errors"] == 3
    assert report["providers"]["local-v1"]["all_calls"]["cost_usd_micros"] is None
