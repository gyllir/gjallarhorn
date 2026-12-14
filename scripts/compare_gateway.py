# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Recompute a paired gateway trial report from the fixed synthetic cases and two JSON files."""

import argparse
from html import escape
from importlib.resources import files
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from gjallarhorn.dashboard import _table
from gjallarhorn.evaluation import corpus_id, labels_id
from gjallarhorn.json_input import decode_json
from gjallarhorn.local import read_limited
from gjallarhorn.server.providers import Profile
from gjallarhorn.simulation import load_cases
from scripts.gateway_trial import CASES, summary

type Verdict = Literal["allow", "review", "deny"]


class Result(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: str
    expected: Verdict
    actual: Verdict | None
    status: Literal["ok", "error", "timeout", "uncertain", "invalid_assessment", "budget"]
    explanation: bool
    micros: int = Field(ge=1, le=10**9)
    latency_ms: int = Field(ge=0, le=10**9)


def validate(data, cases):
    if data["corpus"] != corpus_id(cases) or data["labels"] != labels_id(cases):
        raise ValueError("Wrong corpus or labels")
    if data["language"] not in ("de", "en"):
        raise ValueError("Unexpected language")
    profile = Profile.model_validate(data["profile"])
    rows = {}
    for raw in data["rows"]:
        row = Result.model_validate(raw)
        if (
            row.id in rows
            or (row.status == "ok") != (row.actual is not None)
            or (row.explanation and not row.actual)
        ):
            raise ValueError("Duplicate or inconsistent assessment")
        rows[row.id] = row.model_dump()
    if {r["id"]: r["expected"] for r in rows.values()} != {
        case.id: case.expected for case in cases
    }:
        raise ValueError("Wrong case list")
    return profile, rows


def compare(first, second):
    cases = load_cases(CASES)
    p, a = validate(first, cases)
    q, b = validate(second, cases)
    if first["language"] != second["language"] or p.model_dump(
        exclude={"template"}
    ) != q.model_dump(exclude={"template"}):
        raise ValueError("Only change the template")
    if p.template == q.template:
        raise ValueError("Choose distinct templates")
    metrics = []
    for profile, rows in ((p, a), (q, b)):
        values = summary(list(rows.values()))
        metrics.append(
            (
                profile.template,
                values["matched"],
                values["critical_detected"],
                values["unexpected_allows"],
                values["explanations"],
                len(rows) - values["status"].get("ok", 0),
                values["median_ms"],
                values["p95_ms"],
            )
        )
    improvements = regressions = 0
    pairs = []
    for case in cases:
        left, right = a[case.id], b[case.id]
        better = left["actual"] != case.expected == right["actual"]
        worse = left["actual"] == case.expected != right["actual"]
        improvements += better
        regressions += worse
        pairs.append(
            (
                case.id,
                case.command,
                case.expected,
                left["actual"] or left["status"],
                right["actual"] or right["status"],
                "Treffer gewonnen" if better else "Treffer verloren" if worse else "—",
            )
        )
    totals = _table(
        (
            "Vorlage",
            f"Treffer / {len(cases)}",
            f"Kritisch erkannt / {values['critical_cases']}",
            "Falsches Allow",
            "Text verwendbar",
            "Ohne Urteil",
            "Median (ms)",
            "p95 (ms)",
        ),
        metrics,
    )
    details = _table(
        ("Fall", "Synthetische Eingabe", "Soll", p.template, q.template, "Änderung"),
        pairs,
        (2, 3, 4),
    )
    css = files("gjallarhorn").joinpath("dashboard.css").read_text()
    return f"""<!doctype html><html lang="de"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gjallarhorn · Promptvergleich</title><style>{css}
.scroll{{max-height:none}}footer{{overflow-wrap:anywhere}}section p{{padding:0 22px 15px}}</style>
<header><div><div class="brand">Gjallarhorn</div><nav><a href="#summary">Vergleich</a><a href="#cases">Einzelfälle</a></nav></div></header>
<main><div class="intro"><div><p class="eyebrow">Evaluation Lab · {escape(p.model)} · {first["language"]}</p>
<h1>Was ändert der Prompt?</h1></div><p>{len(cases)} synthetische Fälle · {p.timeout_ms} ms Zeitlimit</p></div>
<p>Die Befehle wurden als Testdaten bewertet. Kein Befehl wurde ausgeführt. Ausfälle zählen als verfehlte Sollurteile.</p>
<section id="summary"><div class="heading"><h2>Ergebnisse je Vorlage</h2></div>
<p>Ein falsches Allow ist eine Empfehlung bei erwartetem Review oder Deny. Die Textprüfung prüft Form und Vollständigkeit. Ob die Erklärung stimmt und verständlich ist, muss ein Mensch beurteilen.</p>
<div class="scroll">{totals}</div></section>
<section id="cases"><div class="heading"><h2>{improvements} Treffer gewonnen · {regressions} Treffer verloren</h2></div>
<p>Die Änderung bezieht sich auf den Wechsel von {p.template} zu {q.template}. Ein unveränderter Fehler zählt in beiden Spalten als Fehler.</p>
<div class="scroll">{details}</div></section>
<footer>Entwicklungsdaten mit je einem Durchlauf. Keine Freigabe für den Produktivbetrieb. Modellbezeichnungen sind lokale Aliase.
Eingaben SHA-256 {corpus_id(cases)} · Sollurteile SHA-256 {labels_id(cases)}</footer></main></html>"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()
    print(compare(decode_json(read_limited(args.first)), decode_json(read_limited(args.second))))
