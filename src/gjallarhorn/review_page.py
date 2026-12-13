"""Private, read-only view of a live request. Only the terminal can sign."""

import json
import os
import tempfile
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from html import escape
from importlib.resources import files
from pathlib import Path
from string import Template


def render(challenge: dict, summary: str, text: str) -> str:
    de = challenge["details"].get("language") == "de"
    template = Template(files(__package__).joinpath("review.html").read_text(encoding="utf-8"))
    expires = datetime.fromtimestamp(challenge["expires"], UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    return template.substitute(
        language="de" if de else "en",
        title="Freigabe prüfen" if de else "Review request",
        action_title="Angeforderte Aktion" if de else "Requested action",
        context_title="Anfrage und Richtlinie" if de else "Request and policy",
        note="Nur im geschützten Terminal bestätigen. Zum Ablehnen dort die Eingabetaste drücken."
        if de
        else "Confirm only in the protected terminal. Press Enter there to decline.",
        expiry="Gültig bis" if de else "Expires",
        expires=expires,
        summary=escape(summary),
        text=escape(text),
        action=escape(json.dumps(challenge["action"], ensure_ascii=True, indent=2)),
        event=escape(json.dumps(challenge["event"], ensure_ascii=True, indent=2)),
    )


@contextmanager
def preview(directory: Path, challenge: dict, summary: str, text: str):
    # The caller supplies the same protected directory as the reviewer socket.
    with tempfile.TemporaryDirectory(dir=directory, prefix="review-") as root:
        path = Path(root) / "request.html"
        html = render(challenge, summary, text)
        with os.fdopen(
            os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8"
        ) as file:
            file.write(html)
        if time.time() >= challenge["expires"]:
            raise TimeoutError
        yield path.as_uri()
