/* SPDX-FileCopyrightText: 2026 Ronny Fauth
 * SPDX-License-Identifier: MPL-2.0
 * Failed requests, repeated steps and comparisons with a simulated local session. */
const { chromium } = require("playwright");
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
  disclosure: "analysis", retries: 0, ...extra,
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
const simulation = (extra = {}) => ({
  candidate: "A2", current: "A1", action: "propose", plan: "f".repeat(64), results: [],
  summary: { cases: 1, mismatches: 0, new_allows: 0, response_changes: 0 },
  coverage: { uncovered_new_allows: [], uncovered_changes: [] },
  judge: { before: null, after: null }, ...extra,
});

let browser;
/** Open the console. Each handler returns a result, or fail(status). */
async function open(kind, handlers = {}, { signIn = true } = {}) {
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
    const answer = rpc[op]?.(params, calls.filter((c) => c.op === op).length) ?? fail(404);
    if (answer?.status >= 400) return route.fulfill({ status: answer.status, json: null });
    return route.fulfill({ json: answer, headers: { "X-Console-Seconds": "900" } });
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
    await ui.click("Save update");
    const compare = ui.modal.locator("#conflict");
    await compare.waitFor();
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
    await ui.modal.getByLabel("Rationale").fill("Still looking.");
    await ui.modal.getByLabel("Finding status").selectOption("investigating");
    saved = [version(2, { state: "resolved" }), ...saved];
    await ui.click("Save update");
    await ui.modal.getByText(/Your status investigating is unavailable/).waitFor();
    assert.deepEqual(await ui.modal.getByLabel("Finding status").locator("option").allTextContents(), ["open"]);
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
    await ui.text("Decision trace");
    assert.deepEqual([ui.count("incident"), ui.count("trace")], [1, 0]);
    await ui.click("Close dialog");
    await ui.click("Inspect");
    await ui.click("View decision trace");
    await ui.text("Decision trace");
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
      await ui.text("Decision trace");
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
