# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""One disposable demo per container start, using only the private PostgreSQL socket."""

import json
import secrets
import signal
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Event, Thread

import psycopg
from psycopg import sql

from gjallarhorn.client import Client
from gjallarhorn.console import Console
from gjallarhorn.local import Config
from gjallarhorn.server.store import migrate
from scripts.console_demo import sample
from scripts.demo import running_server

WORK = Path("/tmp/exercise")
SOCKET = "host=/var/run/postgresql user=postgres"


class DemoConsole(Console):
    def server_bind(self):
        # Docker forwards loopback ports to this container's network interface.
        # Keep the browser Host, Origin and session checks of the local console.
        self.server_address = ("0.0.0.0", self.server_address[1])
        super().server_bind()


@contextmanager
def database():
    name = "exercise_" + secrets.token_hex(8)
    with psycopg.connect(SOCKET, autocommit=True) as db:
        db.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        try:
            dsn = f"{SOCKET} dbname={name}"
            migrate(dsn)
            yield dsn
        finally:
            db.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))


def main():
    stop = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    WORK.mkdir(mode=0o700)
    with (
        database() as dsn,
        running_server(dsn, synthetic_audit=True) as server,
        ExitStack() as stack,
    ):
        team, clients = sample(dsn, server, WORK)
        (WORK / "device.json").write_text(json.dumps([server[0], team.device.token]))
        print("Gjallarhorn demo · synthetic data · private session codes expire in 15 minutes")
        roles = ("Author", "Reviewer", "Reader")
        for port, (role, client) in enumerate(zip(roles, clients, strict=True), 8765):
            console = stack.enter_context(DemoConsole(client, port))
            thread = Thread(target=console.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join, 2)
            stack.callback(console.shutdown)
            print(f"{role}  {console.origin}/  session code  {console.key}")
        print("See docs/team-console.md for the exercise. Ctrl+C to stop.")
        stop.wait()


if __name__ == "__main__":
    if sys.argv[1:] == ["sync"]:
        device = Client(*json.loads((WORK / "device.json").read_text()))
        snapshot = device.sync(Config.load(WORK / "Platform" / "device.toml"))
        print(json.dumps({"revision": snapshot.policy.revision}))
    else:
        main()
