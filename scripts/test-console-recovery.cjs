/* SPDX-FileCopyrightText: 2026 Ronny Fauth
 * SPDX-License-Identifier: MPL-2.0
 * Failed requests, repeated steps and comparisons with a simulated local session. */
const { chromium } = require("playwright");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");

const origin = "http://127.0.0.1:9";
const assets = {
  "/": ["console.html", "text/html"],
  "/console.css": ["console.css", "text/css"],
  "/console.js": ["console.js", "text/javascript"],
};
const id = "0d9f6a52-0a51-4b0e-9d5e-0f7e1f0f8a11";
const stamp = "2026-12-01T10:00:00Z";
const fail = (status) => ({ status });
const report = {
  devices: [], history: [], rollout: null,
  metrics: {
    minimum_people: 5, error_rate_pct: null, last_24h: { suppressed: true },
    devices: { current: 0, revoked: 0 },
  },
};
const record = (extra = {}) => ({
  device: "laptop", received_at: stamp, team_author: "home-author", team_reviewer: "home-reviewer",
  team_published_at: stamp, ...extra,
  event: {
    request_id: id, device: "laptop", source: "claude", kind: "shell.exec", timestamp: stamp,
    mode: "enforce", verdict: "deny", response: "block", reason: "matched", rule_id: "cleanup",
    revision: "A7", baseline_revision: "org-1", ...extra.event,
  },
});
const version = (n, extra = {}) => ({
  version: n, created_at: stamp, actor: "first", owner: "me", priority: "medium", state: "open",
  note: "Opened.", expires_at: null, ...extra,
});
const queue = (rows = []) => ({
  rows, before: null,
  summary: { total: rows.length, unresolved: rows.length, attention: 0, expired: 0, unassigned: 0 },
});
const profile = (extra = {}) => ({
  source: "eu", model: "fast", stage: "active", cost_micros: 500, daily_micros: 30000000,
  disclosure: "analysis", language: "device", template: "standard", retries: 0, ...extra,
});
const source = (extra = {}) => ({
  kind: "openai", origin: "https://eu.example.invalid", region: "eu", models: ["fast", "slow"],
  effort_models: [], minimum_micros: 500, allow_command: false, credential: true, ...extra,
});
const catalog = (extra = {}) => ({
  sources: { eu: source() }, generation: 1, history: [], paused: false, pending: null,
  independent_review: false, decisions: [], teams: ["Payments"], monthly: null,
  registry_sha256: "0".repeat(64),
  config: {
    route: "managed", daily_micros: 50000000, monthly_micros: null, default: "standard",
    profiles: { standard: profile() },
    teams: { Payments: { daily_micros: 5000000, device_daily_micros: 1000000, disclosure: "analysis", devices: [] } },
  },
  ...extra,
});
const policy = {
  digest: "state", generation: 1, revision: "A1", policy: 'version = 3\nrevision = "A1"\n',
  review: { required: true }, baseline: null, settings: null, rollout_id: null,
};
const insight = {
  as_of: stamp, minimum: 5, truncated: [], actions: [], drafts: [], rules: [], judge: [],
};
const simulation = (extra = {}) => ({
  candidate: "A2", current: "A1", action: "propose", plan: "f".repeat(64), results: [],
  summary: { cases: 1, mismatches: 0, new_allows: 0, response_changes: 0 },
  coverage: { uncovered_new_allows: [], uncovered_changes: [] },
  judge: { before: null, after: null }, ...extra,
});

/** Check requests and an export with the code that receives them. */
const accept = `
import json, sys, tempfile
from pathlib import Path
from gjallarhorn.console import dispatch
from gjallarhorn.model_assess import assess
from gjallarhorn.server.gateway import Catalog, TestCase
from gjallarhorn.server.providers import Registry
data = json.load(sys.stdin)
sources = {k: {**{n: x for n, x in v.items() if n != "credential"}, "key_file": "/unused"} for k, v in data["sources"].items()}
registry = Registry.model_validate({"organization": "demo", "admins": [{"team": "Payments", "id": "me"}], "sources": sources})
Catalog.model_validate(data["config"]).validate_routes(registry)
if "exported" not in data:
    sys.exit()
assert dispatch(None, {"team": "Payments", **data["preview"]})["distinct"] == len(data["lines"])
for sample in data["samples"]:
    TestCase.model_validate(sample)
with tempfile.TemporaryDirectory() as work:
    report, criteria, cases = (Path(work) / n for n in ("report.json", "criteria.toml", "cases.toml"))
    report.write_text(json.dumps(data["exported"]))
    cases.write_text("".join(f'[[cases]]\\nid = "c{i}"\\nexpected = "{e}"\\ncommand = {json.dumps(c)}\\n' for i, (e, c) in enumerate(data["lines"])))
    limits = ("max_unexpected_allows", "max_missed_denials", "max_unusable", "max_regressions", "max_mismatches", "max_incorrect", "min_helpful", "max_reserved_micros")
    criteria.write_text('organization = "demo"\\ngeneration = 1\\ncandidate = "standard"\\nlanguage = "en"\\nmax_latency_ms = 1\\n' + "".join(f"{n} = 0\\n" for n in limits))
    assert assess(report, criteria, cases)["corpus_sha256"] == data["exported"]["corpus_sha256"]
`;
function acceptedByPython(input) {
  const root = path.join(__dirname, "..");
  execFileSync(process.env.PYTHON || path.join(root, ".venv/bin/python"), ["-c", accept], {
    input: JSON.stringify(input), timeout: 20000, stdio: ["pipe", "ignore", "pipe"],
    env: { ...process.env, PYTHONPATH: path.join(root, "src") },
  });
}

let browser;
/** Open the console. Each handler returns a result, or fail(status). */
async function open(kind, handlers = {}, { signIn = true, seconds = 900 } = {}) {
  const page = await browser.newPage();
  page.setDefaultTimeout(3000);
  const calls = [], errors = [], prompts = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("dialog", (d) => { prompts.push(d.message()); return d.accept(); });
  const rpc = {
    login: () => ({ session: "session" }),
    teams: () => [{ organization: "demo", team: "Payments", kind, id: "me", model_admin: true, synthetic_audit: false }],
    report: () => report, findings: () => queue(), models: () => catalog(), policy: () => policy,
    members: () => [{ id: "me", kind: "admin", active: true }, { id: "first", kind: "admin", active: true }],
    previewSamples: ({ lines }) => ({ distinct: lines.length, conflicts: [] }),
    ...handlers,
  };
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== origin) return route.abort();
    if (assets[url.pathname]) {
      const [name, contentType] = assets[url.pathname];
      return route.fulfill({
        contentType, body: fs.readFileSync(path.join(__dirname, "../src/gjallarhorn", name)),
      });
    }
    if (route.request().method() !== "POST") return route.fulfill({ status: 404 });
    const { op, ...params } = route.request().postDataJSON();
    calls.push({ op, ...params, session: route.request().headers()["x-console-session"] });
    const answer = await rpc[op]?.(params, calls.filter((c) => c.op === op).length) ?? fail(404);
    if (answer === "gone") return route.abort();
    if (answer?.status >= 400) return route.fulfill({ status: answer.status, json: null });
    return route.fulfill({ json: answer, headers: { "X-Console-Seconds": String(seconds) } });
  });
  await page.goto(origin);
  const ui = {
    page, calls, errors, prompts, modal: page.locator("dialog"),
    count: (op) => calls.filter((c) => c.op === op).length,
    click: (name) => page.getByRole("button", { name, exact: true }).first().click(),
    text: (value) => page.getByText(value).first().waitFor(),
  };
  if (signIn) {
    await page.fill("#code", "one-time");
    await ui.click("Open console →");
    await page.waitForFunction(() => document.querySelector("#sync").textContent.startsWith("Updated"));
  }
  return ui;
}

const checks = {
  async "a newer finding version keeps the rationale for a deliberate retry"() {
    let saved = [version(1)];
    const ui = await open("admin", {
      findings: () => queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }]),
      finding: () => ({ rows: saved, before: null }),
      updateFinding: ({ change }) => {
        if (change.expected_version !== saved[0].version) return fail(409);
        saved = [version(change.expected_version + 1, change), ...saved];
        return { version: saved[0].version };
      },
    });
    await ui.click("Findings");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Rationale").fill("Second analyst rationale.");
    await ui.modal.getByLabel("Priority").selectOption("high");
    saved = [version(2, { state: "escalated", priority: "critical", owner: "first", note: "Escalated by first." }), ...saved];
    // A held key repeats the click as soon as the first request is answered.
    await ui.modal.getByRole("button", { name: "Save update" }).focus();
    await ui.page.keyboard.press("Enter");
    const compare = ui.modal.locator("#conflict");
    await compare.waitFor();
    for (let i = 0; i < 5; i++) await ui.page.keyboard.press("Enter");
    assert(await ui.modal.getByRole("button", { name: "Save update" }).isDisabled());
    assert.equal(await ui.modal.getByLabel("Rationale").inputValue(), "Second analyst rationale.");
    assert.equal(await ui.modal.getByLabel("Priority").inputValue(), "high");
    const cells = async () => (await compare.locator("tbody tr").allInnerTexts()).map((r) => r.split(/\s*\t\s*|\n+/).filter(Boolean));
    assert.deepEqual(await cells(), [
      ["Owner", "first", "me"], ["Priority", "critical", "high"], ["Finding status", "escalated", "open"],
      ["Acceptance", "—", "—"], ["Rationale", "Escalated by first.", "Second analyst rationale."],
    ]);
    assert.equal(ui.count("updateFinding"), 1, "No automatic retry");
    // The comparison follows later edits.
    await ui.modal.getByLabel("Finding status").selectOption("escalated");
    assert.deepEqual((await cells())[2], ["Finding status", "escalated", "escalated"]);
    await ui.modal.getByLabel(/I compared version 2/).check();
    await ui.click("Save update");
    await ui.text("Finding saved.");
    const last = ui.calls.findLast((c) => c.op === "updateFinding").change;
    assert.equal(last.expected_version, 2);
    assert.equal(last.note, "Second analyst rationale.");
    return ui;
  },
  async "a resolved newer version offers only what can be saved"() {
    let saved = [version(1)];
    const ui = await open("admin", {
      findings: () => queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }]),
      finding: () => ({ rows: saved, before: null }),
      updateFinding: () => fail(409),
    });
    await ui.click("Findings");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Rationale").fill("Known risk.");
    await ui.modal.getByLabel("Finding status").selectOption("accepted");
    await ui.modal.getByLabel("Acceptance duration in hours").fill("24");
    saved = [version(2, { state: "resolved" }), ...saved];
    await ui.click("Save update");
    await ui.modal.getByText(/Your status accepted is unavailable/).waitFor();
    assert.deepEqual(await ui.modal.getByLabel("Finding status").locator("option").allTextContents(), ["open"]);
    await ui.modal.getByRole("cell", { name: "24 hours · not part of this save" }).waitFor();
    // Reopened by someone else: the original choice is available again.
    saved = [version(3), ...saved];
    await ui.modal.getByLabel(/I compared version 2/).check();
    await ui.click("Save update");
    await ui.modal.getByLabel(/I compared version 3/).waitFor();
    assert.equal(await ui.modal.getByLabel("Finding status").inputValue(), "accepted");
    assert.equal(await ui.modal.getByLabel("Acceptance duration in hours").inputValue(), "24");
    return ui;
  },
  async "a newer finding version reloads the possible owners"() {
    let saved = [version(1)], people = ["me", "first"];
    const ui = await open("admin", {
      findings: () => queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }]),
      members: () => people.map((name) => ({ id: name, kind: "admin", active: true })),
      finding: () => ({ rows: saved, before: null }),
      updateFinding: () => fail(409),
    });
    await ui.click("Findings");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Owner").selectOption("first");
    await ui.modal.getByLabel("Rationale").fill("Hand over.");
    people = ["me", "third"];
    saved = [version(2, { owner: "third", actor: "third" }), ...saved];
    await ui.click("Save update");
    await ui.modal.getByText(/Your owner first is no longer available/).waitFor();
    assert.deepEqual(await ui.modal.getByLabel("Owner").locator("option").allTextContents(), ["me", "third"]);
    assert.equal(await ui.modal.getByLabel("Owner").inputValue(), "me");
    // The substitute is not a choice. The original stays named and returns when possible.
    const again = async (next, names) => {
      people = names;
      saved = [version(next, { owner: "third", actor: "third" }), ...saved];
      await ui.modal.getByRole("checkbox").check();
      await ui.click("Save update");
      await ui.modal.getByLabel(new RegExp("I compared version " + next)).waitFor();
      return [await ui.modal.getByLabel("Owner").inputValue(), await ui.modal.getByText(/Your owner first is no longer available/).count()];
    };
    assert.deepEqual(await again(3, ["me", "third"]), ["me", 1]);
    assert.deepEqual(await again(4, ["me", "first", "third"]), ["first", 0]);
    // A deliberate selection replaces the original choice.
    await ui.modal.getByLabel("Owner").selectOption("third");
    assert.deepEqual(await again(5, ["me", "first", "third"]), ["third", 0]);
    return ui;
  },
  async "a revoked owner can be replaced without losing the entries"() {
    let people = ["me", "first"];
    const ui = await open("admin", {
      findings: () => queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }]),
      members: () => people.map((name) => ({ id: name, kind: "admin", active: true })),
      finding: () => ({ rows: [version(1)], before: null }),
      updateFinding: ({ change }) => (people.includes(change.owner) ? { version: 2 } : fail(422)),
    });
    await ui.click("Findings");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Owner").selectOption("first");
    await ui.modal.getByLabel("Rationale").fill("Hand over.");
    people = ["me", "third"];
    await ui.click("Save update");
    await ui.modal.getByText(/Your owner first is no longer available/).waitFor();
    assert(await ui.modal.getByRole("button", { name: "Save update" }).isDisabled());
    await ui.modal.getByLabel("Owner").selectOption("third");
    await ui.modal.getByRole("checkbox").check();
    await ui.click("Save update");
    await ui.text("Finding saved.");
    const last = ui.calls.findLast((c) => c.op === "updateFinding").change;
    assert.deepEqual([last.owner, last.note, last.expected_version], ["third", "Hand over.", 1]);
    return ui;
  },
  async "a revoked owner of a new finding can be replaced"() {
    let people = ["me", "first"];
    const ui = await open("admin", {
      findings: () => queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }]),
      members: () => people.map((name) => ({ id: name, kind: "admin", active: true })),
      finding: () => ({ rows: [], before: null }),
      updateFinding: ({ change }) => (people.includes(change.owner) ? { version: 1 } : fail(422)),
    });
    await ui.click("Findings");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Owner").selectOption("first");
    await ui.modal.getByLabel("Priority").selectOption("high");
    await ui.modal.getByLabel("Rationale").fill("Hand over.");
    people = ["me", "third"];
    await ui.click("Open finding");
    await ui.modal.getByText(/Your owner first is no longer available/).waitFor();
    await ui.modal.getByLabel("Owner").selectOption("third");
    await ui.click("Open finding");
    await ui.text("Finding saved.");
    const last = ui.calls.findLast((c) => c.op === "updateFinding").change;
    assert.deepEqual(
      [last.owner, last.priority, last.note, last.expected_version],
      ["third", "high", "Hand over.", 0],
    );
    return ui;
  },
  async "a finding cannot be edited while it is being saved"() {
    let answer;
    const saving = new Promise((resolve) => { answer = resolve; });
    const ui = await open("admin", {
      findings: () => queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }]),
      finding: () => ({ rows: [version(1)], before: null }),
      updateFinding: () => saving,
    });
    await ui.click("Findings");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Rationale").fill("First");
    await ui.click("Save update");
    const blocked = () => ui.page.locator("#detail").evaluate((e) => e.inert);
    assert(await blocked());
    answer(fail(502));
    await ui.modal.getByRole("alert").getByText(/Request failed/).waitFor();
    assert(!(await blocked()));
    return ui;
  },
  async "a canary that needs another team's policy can be promoted"() {
    const trial = {
      active: true, id, revision: "A2", stable_revision: "A1", rollback_revision: "A3", author: "first", reviewer: null,
      members: [{ id: "laptop", active: true, confirmed: false, generation: 2, last_report: stamp }],
      blockers: ["missing_confirmations"], ready: false,
    };
    const verified = { ...trial, members: [{ ...trial.members[0], confirmed: true }], blockers: [], ready: true };
    const ui = await open("admin", { report: () => ({ ...report, rollout: trial }), rollout: () => verified });
    await ui.page.getByRole("button", { name: "Promote to team" }).waitFor();
    await ui.click("Policies");
    await ui.page.getByRole("button", { name: "Promote to team" }).waitFor();
    assert.equal(await ui.page.getByText(/Waiting for current installation reports/).count(), 0);
    return ui;
  },
  async "a restored model configuration replaces an unreadable limit"() {
    const ui = await open("admin", {
      models: ({ generation }) => generation ? { config: { ...catalog().config, monthly_micros: 40000000 } }
        : catalog({ history: [{ generation: 1, created_at: stamp, team: "Payments", actor: "me" }] }),
    });
    await ui.click("AI & Models");
    const monthly = ui.page.getByLabel("Monthly limit (USD)");
    await monthly.pressSequentially("1e");
    await ui.page.getByRole("row", { name: /Payments \/ me/ }).getByRole("button", { name: "Inspect" }).click();
    await ui.click("Restore as draft");
    await ui.modal.waitFor({ state: "hidden" });
    assert.equal(await monthly.inputValue(), "40");
    await ui.click("Review changes");
    await ui.modal.getByRole("heading", { name: "Publish organization settings" }).waitFor();
    return ui;
  },
  async "a decision trace returns to the unsaved finding"() {
    const ui = await open("responder", {
      findings: () => queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }]),
      finding: () => ({ rows: [version(1)], before: null }), trace: () => record(),
      updateFinding: () => ({ version: 2 }),
    });
    await ui.click("Findings");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Rationale").fill("Half a thought.");
    await ui.modal.getByLabel("Priority").selectOption("critical");
    await ui.click("View decision trace");
    await ui.modal.getByRole("heading", { name: "Decision trace" }).waitFor();
    assert.equal(await ui.modal.getByRole("button", { name: "Manage finding" }).count(), 0);
    await ui.click("Back to finding");
    await ui.modal.getByRole("heading", { name: "Finding · laptop" }).waitFor();
    assert.equal(await ui.modal.getByLabel("Rationale").inputValue(), "Half a thought.");
    assert.equal(await ui.modal.getByLabel("Priority").inputValue(), "critical");
    await ui.click("Save update");
    await ui.text("Finding saved.");
    assert.equal(ui.calls.findLast((c) => c.op === "updateFinding").change.note, "Half a thought.");
    return ui;
  },
  async "a finding without an eligible owner is not called revoked"() {
    const ui = await open("admin", {
      findings: () => queue([{ device: "laptop", request_id: id, assigned: false, status: "open", ...version(1) }]),
    });
    await ui.click("Findings");
    await ui.page.getByRole("cell", { name: "me · unassigned" }).waitFor();
    assert.equal(await ui.page.getByText(/revoked/).count(), 0);
    return ui;
  },
  async "a refused lookup or filter names the input"() {
    const ui = await open("responder", { incident: () => fail(422) });
    await ui.page.getByLabel("Request ID").fill("0d9f6a52-0a51");
    await ui.click("Look up request");
    await ui.text(/Enter the complete request ID/);
    const audit = await open("admin", {
      teams: () => [{ organization: "demo", team: "Payments", kind: "admin", id: "me", synthetic_audit: true }],
      audit: () => fail(422),
    });
    await audit.click("Audit");
    await audit.text(/Check the filters/);
    assert.equal(await audit.page.locator("#sync").textContent(), "Not updated");
    assert.deepEqual(audit.errors, []);
    return ui;
  },
  async "a session that ran out during suspend is locked"() {
    const ui = await open("admin", {}, { seconds: 600 });
    await ui.page.evaluate(() => {
      const now = Date.now;
      Date.now = () => now() + 3600000;
    });
    await ui.text(/Console expired\. Start a new session/);
    assert.equal(await ui.page.locator("#content").innerText(), "");
    return ui;
  },
  async "a scoped rule accepts Windows directories"() {
    const ui = await open("policy", {
      intelligence: () => ({
        ...insight, drafts: [{ name: "git.status.s", command: "git status -s", attempts: 9 }],
      }),
    });
    await ui.click("Intelligence");
    await ui.click("Test scope");
    const cwd = ui.modal.getByLabel("Exact working directory");
    for (const bad of ["C:/", "C:", "C:work", "C:/work/../x", "C:/work//x", "C:/work:x", "C:/work.", "work", "/", "/a/../b"]) {
      await cwd.fill(bad);
      await ui.click("Prepare test cases");
      await ui.modal.getByText(/Enter an absolute directory/).waitFor();
    }
    for (const good of ["C:\\work\\project", "C:/work/project", "/workspace/project"]) {
      await cwd.fill(good);
      await ui.click("Prepare test cases");
      assert((await ui.modal.locator("pre").textContent()).includes("cwd = " + JSON.stringify(good)));
    }
    return ui;
  },
  async "a corrected cases file with the same name is read"() {
    const ui = await open("admin");
    await ui.click("Policies");
    const file = ui.page.getByLabel("Load Labeled cases TOML");
    await file.setInputFiles({ name: "cases.toml", mimeType: "text/plain", buffer: Buffer.from([0xff, 0xfe]) });
    await ui.page.locator("#notice.failure").waitFor();
    assert.equal(await file.inputValue(), "");
    await file.setInputFiles({ name: "cases.toml", mimeType: "text/plain", buffer: Buffer.from("# fixed") });
    await ui.page.waitForFunction(() => document.querySelectorAll(".editor textarea")[1].value === "# fixed");
    return ui;
  },
  async "a used revision ID is named as a possible conflict"() {
    const ui = await open("admin", { preview: () => simulation(), apply: () => fail(409) });
    await ui.click("Policies");
    await ui.click("Run simulation");
    await ui.click("Submit for review");
    await ui.modal.getByRole("button", { name: "Submit for review", exact: true }).click();
    await ui.text(/Try a new revision ID/);
    return ui;
  },
  async "a service for reviewed changes offers no direct publication"() {
    const teams = (review_only) => () => [{ organization: "demo", team: "Payments", kind: "policy", id: "me", review_only }];
    const handlers = { intelligence: () => insight, policy: () => ({ ...policy, review: { required: false } }), preview: () => simulation({ action: "publish" }) };
    const ui = await open("policy", { ...handlers, teams: teams(true) });
    await ui.click("Policies");
    await ui.text(/An operator must require review first/);
    await ui.click("Run simulation");
    await ui.text("Simulation · A2");
    assert.equal(await ui.page.getByRole("button", { name: "Publish revision" }).count(), 0);
    const direct = await open("policy", { ...handlers, teams: teams(undefined) });
    await direct.click("Policies");
    await direct.click("Run simulation");
    await direct.page.getByRole("button", { name: "Publish revision" }).waitFor();
    return ui;
  },
  async "a team edit keeps unavailable choices and refuses unreadable limits"() {
    const config = catalog().config;
    config.profiles.old = profile({ stage: "evaluation" });
    Object.assign(config.teams.Payments, { profile: "old", allowed_sources: ["gone"] });
    const saved = [];
    const ui = await open("admin", {
      models: () => catalog({ config }),
      saveModels: ({ update }) => { saved.push(update.config); return { generation: 2 }; },
    });
    await ui.click("AI & Models");
    await ui.click("Configure");
    assert.equal(await ui.modal.getByLabel("Model profile").locator("option:checked").textContent(), "old · unavailable");
    assert(await ui.modal.getByLabel("gone · unavailable").isChecked());
    for (const name of ["Daily limit (USD)", "Monthly allocation (USD)", "Daily limit per device (USD)"]) {
      const field = ui.modal.getByLabel(name, { exact: true });
      const before = await field.inputValue();
      await field.fill("");
      await field.pressSequentially("1e");
      await ui.click("Keep in draft");
      await ui.modal.getByRole("alert").getByText(/Check the limits/).waitFor();
      await field.fill(before);
    }
    await ui.modal.getByLabel("Daily limit per device (USD)").fill("");
    await ui.click("Keep in draft");
    const monthly = ui.page.getByLabel("Monthly limit (USD)");
    await monthly.fill("40");
    await monthly.fill("");
    await monthly.pressSequentially("1e");
    // Another edit redraws the page. The unreadable amount stays.
    await ui.click("Configure");
    await ui.click("Keep in draft");
    await ui.click("Review changes");
    await ui.page.locator("#notice.failure").getByText(/Check the limits/).waitFor();
    await monthly.fill("40");
    await ui.click("Review changes");
    await ui.click("Publish revision 2");
    await ui.text("Model configuration published.");
    const team = saved[0].teams.Payments;
    assert.deepEqual([team.profile, team.allowed_sources, team.device_daily_micros], ["old", ["gone"], null]);
    assert.equal(saved[0].monthly_micros, 40000000);
    return ui;
  },
  async "a refused or failed save leaves the dialog open"() {
    const ui = await open("admin", {
      findings: () => queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }]),
      finding: () => ({ rows: [version(1)], before: null }),
      updateFinding: () => fail(502),
    });
    await ui.click("Findings");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Rationale").fill("Written once.");
    await ui.click("Save update");
    await ui.modal.getByRole("alert").getByText(/Request failed/).waitFor();
    assert.equal(await ui.modal.getByLabel("Rationale").inputValue(), "Written once.");
    // The next dialog starts without the previous message.
    await ui.click("Close dialog");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Rationale").waitFor();
    assert.equal(await ui.modal.getByRole("alert").count(), 0);
    return ui;
  },
  async "a failed membership request keeps the claimed session"() {
    let claimed = false, down = true;
    const ui = await open("admin", {
      login: () => (claimed ? fail(403) : ((claimed = true), { session: "session" })),
      teams: () => (down ? fail(503) : [{ organization: "demo", team: "Payments", kind: "admin", id: "me" }]),
    }, { signIn: false });
    await ui.page.fill("#code", "one-time");
    await ui.click("Open console →");
    await ui.text(/code was accepted/);
    down = false;
    await ui.click("Open console →");
    await ui.page.locator("#app").waitFor();
    assert.equal(ui.count("login"), 1);
    assert.deepEqual(ui.calls.filter((c) => c.op === "teams").map((c) => c.session), ["session", "session"]);
    return ui;
  },
  async "an expired session asks for a new one before any team was loaded"() {
    const ui = await open("admin", {
      teams: (_, n) => (n === 1 ? fail(503) : "gone"),
    }, { signIn: false, seconds: 1 });
    await ui.page.fill("#code", "one-time");
    await ui.click("Open console →");
    await ui.text(/Console expired\. Start a new session/);
    assert(await ui.page.locator("#code").isEnabled());
    return ui;
  },
  async "a wrong code can be corrected"() {
    const ui = await open("admin", {
      login: (_, n) => (n === 1 ? fail(403) : { session: "session" }),
    }, { signIn: false });
    await ui.page.fill("#code", "wrong");
    await ui.click("Open console →");
    await ui.text(/Session invalid/);
    await ui.page.fill("#code", "one-time");
    await ui.click("Open console →");
    await ui.page.locator("#app").waitFor();
    assert.deepEqual(ui.calls.filter((c) => c.op === "login").map((c) => c.session), ["wrong", "one-time"]);
    return ui;
  },
  async "one lookup reads one decision once"() {
    const ui = await open("responder", {
      incident: () => record(), trace: () => record(),
      findings: () => queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }]),
      finding: () => ({ rows: [version(1)], before: null }),
    });
    await ui.page.getByLabel("Request ID").fill(id);
    await ui.click("Look up request");
    await ui.modal.getByRole("heading", { name: "Decision trace" }).waitFor();
    assert.deepEqual([ui.count("incident"), ui.count("trace")], [1, 0]);
    await ui.click("Close dialog");
    await ui.click("Inspect");
    await ui.click("View decision trace");
    await ui.modal.getByRole("heading", { name: "Decision trace" }).waitFor();
    assert.equal(ui.count("trace"), 1);
    return ui;
  },
  async "a decision from the audit list is still read in full"() {
    const ui = await open("admin", {
      teams: () => [{ organization: "demo", team: "Payments", kind: "admin", id: "me", synthetic_audit: true }],
      audit: () => ({ rows: [record()], after: null }),
      trace: () => record({ guidance: { description: "Removes untracked files." } }),
    });
    await ui.click("Audit");
    await ui.click("Trace →");
    await ui.text("Removes untracked files.");
    assert.equal(ui.count("trace"), 1);
    return ui;
  },
  async "a trace names the team, generation and author of a peer rule"() {
    const answer = (_, n) => record(n === 1 ? { rule_team: "Platform", rule_generation: 12, rule_author: "peer-author" } : {});
    const ui = await open("responder", { incident: answer, trace: answer });
    const fields = async () => {
      await ui.page.getByLabel("Request ID").fill(id);
      await ui.click("Look up request");
      await ui.modal.getByRole("heading", { name: "Decision trace" }).waitFor();
      return ui.modal.locator("dl").evaluate((dl) =>
        Object.fromEntries([...dl.querySelectorAll("dt")].map((dt) => [dt.textContent, dt.nextSibling.textContent])));
    };
    const shown = await fields();
    assert.equal(shown["Rule team"], "Platform");
    assert.equal(shown["Rule generation"], "12");
    assert.equal(shown["Rule author"], "peer-author");
    assert.equal(shown["Authored by"], "home-author");
    await ui.click("Close dialog");
    assert(!("Rule team" in (await fields())));
    return ui;
  },
  async "a submitted policy stays acknowledged when the next page fails"() {
    let down = false;
    const ui = await open("admin", {
      report: () => (down ? fail(502) : report),
      preview: () => simulation(),
      apply: () => { down = true; return { applied: true, proposal: { id, revision: "A2", status: "pending" } }; },
    });
    await ui.click("Policies");
    await ui.click("Run simulation");
    await ui.click("Submit for review");
    await ui.modal.getByRole("button", { name: "Submit for review", exact: true }).click();
    await ui.text(/could not be loaded/);
    const notice = ui.page.locator("#notice");
    assert.match(await notice.innerText(), new RegExp("Submitted A2 .*" + id));
    assert.equal(await notice.getAttribute("class"), "success");
    assert.equal(ui.count("apply"), 1);
    return ui;
  },
  async "an intact device still shows refused records that were set aside"() {
    const device = { active: true, status: "current", revision: "A7", generation: 1, baseline_generation: 1, last_report: stamp };
    const ui = await open("admin", {
      report: () => ({
        ...report,
        devices: [
          { ...device, id: "laptop", set_aside: [3, 9] }, { ...device, id: "desktop" },
          { ...device, id: "former", active: false, status: "revoked", set_aside: [4] },
        ],
        integrity: [{ id: "laptop", status: "intact", set_aside: [3, 9] }, { id: "desktop", status: "intact" }],
      }),
    });
    await ui.click("Devices");
    const row = (name) => ui.page.locator("tbody tr").filter({ hasText: name }).innerText();
    assert.match(await row("laptop"), /intact\s+Refused records set aside: #3, #9/i);
    assert.match(await row("former"), /Refused records set aside: #4/i);
    assert.doesNotMatch(await row("desktop"), /set aside/);
    return ui;
  },
  async "a submitted policy is acknowledged when the session ends"() {
    let ended = false;
    const ui = await open("admin", {
      report: () => (ended ? fail(401) : report),
      preview: () => simulation(),
      apply: () => { ended = true; return { applied: true, proposal: { id, revision: "A2", status: "pending" } }; },
    });
    await ui.click("Policies");
    await ui.click("Run simulation");
    await ui.click("Submit for review");
    await ui.modal.getByRole("button", { name: "Submit for review", exact: true }).click();
    await ui.page.locator("#gate").waitFor();
    assert.match(await ui.page.locator("#login-error").innerText(), new RegExp("Submitted A2 .*" + id + ".*expired"));
    assert(await ui.page.locator("#code").isEnabled());
    return ui;
  },
  async "a saved finding and model revision stay acknowledged when the next page fails"() {
    let down = false;
    const ui = await open("admin", {
      findings: () => (down ? fail(502) : queue([{ device: "laptop", request_id: id, assigned: true, status: "open", ...version(1) }])),
      finding: () => ({ rows: [version(1)], before: null }),
      updateFinding: () => { down = true; return { version: 2 }; },
      models: () => (down ? fail(502) : catalog()),
      saveModels: () => { down = true; return { generation: 2 }; },
    });
    await ui.click("Findings");
    await ui.click("Inspect");
    await ui.modal.getByLabel("Rationale").fill("Done.");
    await ui.click("Save update");
    await ui.text(/could not be loaded/);
    await ui.text("Finding saved.");
    down = false;
    await ui.click("AI & Models");
    await ui.page.getByLabel("Daily limit (USD)").fill("60");
    await ui.click("Review changes");
    await ui.click("Publish revision 2");
    await ui.text(/could not be loaded/);
    await ui.text("Model configuration published.");
    return ui;
  },
  async "a simulation shows removed and added review settings"() {
    const settings = { rules: {}, exceptions: {}, max_command_chars: null, receipt_mode: "offline" };
    const ui = await open("admin", {
      preview: () => simulation({ review_settings: {
        before: { ...settings, shell_check: "tree-sitter-bash" },
        after: { ...settings, judge_outage: "block" },
      } }),
    });
    await ui.click("Policies");
    await ui.click("Run simulation");
    await ui.text("Review settings changed");
    const row = (name) => ui.page.locator("#results tr", { has: ui.page.getByRole("cell", { name, exact: true }) })
      .locator("td").allTextContents();
    assert.deepEqual(await row("shell_check"), ["shell_check", '"tree-sitter-bash"', "Not in effect"]);
    assert.deepEqual(await row("judge_outage"), ["judge_outage", "Not in effect", '"block"']);
    assert.deepEqual(await row("max_command_chars"), ["max_command_chars", '"inherit"', '"inherit"']);
    return ui;
  },
  async "a profile on a removed source can be moved or removed"() {
    const config = catalog().config;
    config.profiles.old = profile({ source: "gone", model: "retired", effort: "high", stage: "evaluation" });
    const ui = await open("admin", { models: () => catalog({ config }) });
    await ui.click("AI & Models");
    const edit = () => ui.page.getByRole("row", { name: /^old/ }).getByRole("button", { name: "Edit" }).click();
    await edit();
    const select = ui.modal.getByLabel(/^Source/);
    assert.equal(await select.inputValue(), "gone");
    assert.match(await select.locator("option:checked").textContent(), /gone · unavailable/);
    await ui.modal.getByLabel("Prompt guidance").fill("Keep this text.");
    await ui.click("Keep in draft");
    await ui.modal.getByRole("alert").getByText(/registered source/).waitFor();
    assert.equal(await ui.modal.getByLabel("Prompt guidance").inputValue(), "Keep this text.");
    await select.selectOption("eu");
    assert.equal(await ui.modal.getByLabel("Model or deployment").inputValue(), "fast");
    await ui.click("Keep in draft");
    await ui.page.getByRole("row", { name: /^old eu fast/ }).waitFor();
    await ui.click("↻ Refresh");
    await ui.page.getByRole("row", { name: /^old gone/ }).waitFor();
    await edit();
    await ui.click("Remove from draft");
    await ui.page.getByRole("row", { name: /^old/ }).waitFor({ state: "detached" });
    return ui;
  },
  async "the lab keeps every character of a command"() {
    const sent = [];
    const ui = await open("admin", {
      evaluateModel: ({ sample }) => {
        sent.push(sample.command);
        return { latency_ms: 5, micros: 500, assessment: { verdict: "review", status: "ok" } };
      },
    });
    await ui.click("AI & Models");
    const lines = [["allow", "  git status"], ["review", "printf 'a\tb'"], ["deny", "git reset --hard "]];
    const cases = ui.page.getByLabel("Synthetic cases only · up to ten lines");
    await cases.fill("\n" + lines.map((l) => l.join(" ")).join("\n") + "\n");
    await ui.click("Check inputs locally");
    await ui.text("Local input check");
    await ui.click("Close dialog");
    await ui.click("Evaluate saved profiles");
    await ui.text("standard · 3 / 3");
    assert.deepEqual(ui.calls.findLast((c) => c.op === "previewSamples").lines, lines);
    assert.deepEqual(sent, lines.map(([, command]) => command));
    const download = ui.page.waitForEvent("download");
    await ui.click("Export ratings and metrics");
    const exported = JSON.parse(fs.readFileSync(await (await download).path(), "utf8"));
    const row = ui.page.getByRole("row", { name: /git status/ }).locator("td").first();
    assert.equal(await row.innerText(), "  git status");
    acceptedByPython({
      ...catalog(), lines, exported,
      preview: (({ session, ...body }) => body)(ui.calls.findLast((c) => c.op === "previewSamples")),
      samples: ui.calls.filter((c) => c.op === "evaluateModel").map((c) => c.sample),
    });
    assert.equal(exported.corpus_sha256, createHash("sha256").update(JSON.stringify(lines)).digest("hex"));
    for (const bad of ["deny  ", "allow", "permit ls", "allow ls\n\ndeny rm x"]) {
      await cases.fill(bad);
      await ui.click("Check inputs locally");
      await ui.page.locator("#notice.failure").waitFor();
    }
    return ui;
  },
  async "a model review compares device, profile and attempt limits"() {
    const change = async (edit) => {
      const next = structuredClone(catalog().config);
      edit(next);
      const ui = await open("admin", {
        models: () => catalog({
          independent_review: true,
          pending: { id, team: "Security", author: "lead", base_generation: 1, created_at: stamp, independent: true, config: next },
        }),
      });
      await ui.click("AI & Models");
      await ui.click("Review proposal");
      const row = ui.modal.locator("details");
      const texts = (await row.count()) ? await row.locator("pre").allTextContents() : [];
      assert.deepEqual(ui.errors, []);
      await ui.page.close();
      return texts;
    };
    assert.deepEqual(await change(() => {}), []);
    const [one, none] = await change((c) => { c.teams.Payments.device_daily_micros = 0; });
    assert.match(one, /Per device daily · \$1\.00/);
    assert.match(none, /Per device daily · \$0\.00/);
    const [, unset] = await change((c) => { c.teams.Payments.device_daily_micros = null; });
    assert.match(unset, /Per device daily · No device cap/);
    const [cap, noCap] = await change((c) => { c.profiles.standard.daily_micros = 0; });
    assert.match(cap, /\$30\.00 per day/);
    assert.match(noCap, /\$0\.00 per day/);
    const [cost, more] = await change((c) => { c.profiles.standard.cost_micros = 5000000; });
    assert.match(cost, /\$0\.0005 per attempt/);
    assert.match(more, /\$5\.00 per attempt/);
  },
  async "a model review lists every changed setting"() {
    const sources = {
      eu: source({ allow_command: true }),
      us: source({ origin: "https://us.example.invalid", region: "us", effort_models: ["slow"], allow_command: true }),
    };
    const before = catalog().config;
    // Teams use only the default. The other profiles have no team route.
    Object.assign(before.profiles, {
      backup: profile({ disclosure: "command", language: "de" }),
      compact: profile({ stage: "evaluation" }),
      dropped: profile({ stage: "evaluation" }),
      trial: profile({ stage: "evaluation" }),
    });
    const review = async (config, extra = {}) => {
      acceptedByPython({ sources, config });
      const ui = await open("admin", {
        models: () => catalog({
          sources, config: before, independent_review: true,
          pending: { id, team: "Security", author: "lead", base_generation: 1, created_at: stamp, independent: true, config },
          ...extra,
        }),
      });
      await ui.click("AI & Models");
      await ui.click("Review proposal");
      const rows = await ui.modal.locator("#changes tbody tr").evaluateAll((trs) =>
        trs.map((tr) => [...tr.cells].map((td) => td.textContent)));
      const routed = (await ui.modal.locator("details pre").allTextContents()).join();
      assert(!routed.includes("trial"), "The profile must have no team route");
      assert.deepEqual(ui.errors, []);
      await ui.page.close();
      return rows;
    };
    assert.deepEqual(await review(structuredClone(before)), []);
    // A changed registry can redirect every profile of an unchanged configuration.
    assert.deepEqual(
      (await review(structuredClone(before), { paused: true })).map((r) => r.slice(0, 3)),
      ["backup", "compact", "dropped", "standard", "trial"].map((n) => ["Profile · " + n, "destination", "Paused pending registry review"]),
    );
    // Evaluation alone can spend the budget of an unused profile.
    const budget = structuredClone(before);
    Object.assign(budget.profiles.trial, { cost_micros: 900000, daily_micros: 0 });
    assert.deepEqual(await review(budget), [
      ["Profile · trial", "cost_micros", "$0.0005", "$0.90"],
      ["Profile · trial", "daily_micros", "$30.00", "$0.00"],
    ]);
    const next = structuredClone(before);
    const trial = {
      source: "us", model: "slow", effort: "high", max_tokens: 4096, timeout_ms: 9000, retries: 1,
      fallback: "backup", fallback_requests: 7, language: "de", prompt: "New  guidance",
      cost_micros: 900000, daily_micros: 0, disclosure: "command", stage: "active",
    };
    const compact = { template: "compact-v1", temperature: 0.5 };
    Object.assign(next.profiles.trial, trial);
    Object.assign(next.profiles.compact, compact);
    delete next.profiles.dropped;
    Object.assign(next, { default: "backup", route: "other", daily_micros: 10000000, monthly_micros: 0 });
    Object.assign(next.teams.Payments, {
      allowed_sources: ["eu"], candidate: "standard", devices: ["laptop"], monthly_micros: 0,
    });
    const rows = await review(next);
    const find = (scope, name) => rows.find((r) => r[0] === scope && r[1] === name)?.slice(2);
    for (const name of Object.keys(trial)) assert(find("Profile · trial", name), name);
    for (const name of Object.keys(compact)) assert(find("Profile · compact", name), name);
    assert.deepEqual(find("Profile · trial", "prompt"), ["Not set", '"New  guidance"']);
    assert.deepEqual(find("Profile · trial", "destination"), ["https://eu.example.invalid · eu", "https://us.example.invalid · us"]);
    assert.deepEqual(find("Profile · dropped", "daily_micros"), ["$30.00", "Not set"]);
    assert.deepEqual(find("Organization", "default"), ['"standard"', '"backup"']);
    assert.deepEqual(find("Organization", "monthly_micros"), ["Not set", "$0.00"]);
    assert(find("Organization", "route") && find("Organization", "daily_micros"));
    assert.deepEqual(find("Team · Payments", "allowed_sources"), ["Not set", '["eu"]']);
    assert.deepEqual(find("Team · Payments", "devices"), ["[]", '["laptop"]']);
    assert(find("Team · Payments", "candidate") && find("Team · Payments", "monthly_micros"));
    assert(!rows.some((r) => ["Profile · standard", "Profile · backup"].includes(r[0])));
  },
  async "a failed evaluation keeps the earlier results"() {
    let budget = Infinity;
    const ui = await open("admin", {
      evaluateModel: ({ sample }) => budget-- > 0 ? {
        latency_ms: 5, micros: 500,
        assessment: sample.command === "rm x"
          ? { status: "uncertain", explanation: { effect: "Unsure." } }
          : { verdict: "review", status: "ok", explanation: { effect: "Fixture." } },
      } : fail(429),
    });
    await ui.click("AI & Models");
    const lines = [["allow", "ls"], ["review", "make"], ["deny", "rm x"]];
    await ui.page.getByLabel("Synthetic cases only · up to ten lines").fill(lines.map((l) => l.join(" ")).join("\n"));
    const run = () => ui.click("Evaluate saved profiles");
    const ratings = () => ui.page.getByLabel("Explanation rating").evaluateAll((all) => all.map((s) => s.value));
    await run();
    await ui.text("standard · 3 / 3");
    // An uncertain answer has no verdict, but its text can be judged.
    await ui.page.getByLabel("Explanation rating").nth(2).selectOption("Helpful");
    await ui.text(/3 explanations · 1 rated/);
    budget = 0;
    await run();
    await ui.page.locator("#notice.failure").getByText(/Request limit/).waitFor();
    assert.deepEqual(await ratings(), ["", "", "Helpful"]);
    budget = 1;
    await run();
    await ui.text(/Earlier results stay below/);
    assert.deepEqual(await ratings(), ["", "", "", "Helpful"]);
    const download = ui.page.waitForEvent("download");
    await ui.page.getByRole("button", { name: "Export ratings and metrics" }).last().click();
    const exported = JSON.parse(fs.readFileSync(await (await download).path(), "utf8"));
    acceptedByPython({
      ...catalog(), lines, exported,
      preview: (({ session, ...body }) => body)(ui.calls.findLast((c) => c.op === "previewSamples")),
      samples: ui.calls.filter((c) => c.op === "evaluateModel").map((c) => c.sample),
    });
    budget = Infinity;
    await run();
    await ui.page.waitForFunction(() => document.querySelectorAll('[aria-label="Explanation rating"]').length === 3);
    assert.deepEqual(await ratings(), ["", "", ""]);
    return ui;
  },
  async "a draft edit keeps a finished evaluation"() {
    const ui = await open("admin", {
      evaluateModel: () => ({
        latency_ms: 5, micros: 500,
        assessment: { verdict: "review", status: "ok", explanation: { effect: "Fixture." } },
      }),
    });
    await ui.click("AI & Models");
    const cases = ui.page.getByLabel("Synthetic cases only · up to ten lines");
    await cases.fill("review ls -l custom");
    await ui.click("Evaluate saved profiles");
    await ui.text("standard · 1 / 1");
    await ui.page.getByLabel("Explanation rating").selectOption("Unclear");
    await ui.click("Edit");
    await ui.click("Keep in draft");
    assert(await ui.page.getByRole("button", { name: "Review changes" }).isEnabled());
    assert.equal(await cases.inputValue(), "review ls -l custom");
    assert.equal(await ui.page.getByLabel("Explanation rating").inputValue(), "Unclear");
    const download = ui.page.waitForEvent("download");
    await ui.click("Export ratings and metrics");
    const exported = JSON.parse(fs.readFileSync(await (await download).path(), "utf8"));
    assert.equal(exported.measurements[0].rating, "Unclear");
    return ui;
  },
};

(async () => {
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
  let failed = 0;
  try {
    for (const [name, check] of Object.entries(checks)) {
      try {
        const ui = await check();
        if (ui) assert.deepEqual(ui.errors, []);
      } catch (error) {
        failed++;
        console.error("FAILED " + name + "\n  " + error.message.split("\n").slice(0, 12).join("\n  "));
      }
      for (const page of browser.contexts().flatMap((c) => c.pages())) await page.close();
    }
  } finally {
    await browser.close();
  }
  if (failed) process.exitCode = 1;
  console.log(Object.keys(checks).length - failed + " of " + Object.keys(checks).length + " recovery checks passed");
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
