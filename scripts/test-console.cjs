/* SPDX-FileCopyrightText: 2026 Ronny Fauth
 * SPDX-License-Identifier: MPL-2.0 */
const { chromium } = require("playwright");
const { strict: assert } = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
function composeSessions() {
  const logs = execFileSync("docker", ["compose", "logs", "--no-log-prefix", "--no-color", "demo"], {
    encoding: "utf8",
    timeout: 10000,
  });
  const sessions = ["Author", "Reviewer", "Reader"].map((role, i) => {
    const origin = "http://127.0.0.1:" + (8765 + i);
    const prefix = role + "  " + origin + "/  session code  ";
    const line = logs.split("\n").findLast((text) => text.startsWith(prefix));
    assert.ok(line, "Missing " + role + " session");
    return { origin, code: line.slice(prefix.length) };
  });
  return { sessions, sync: ["docker", "compose", "exec", "-T", "demo", "python", "-m", "scripts.compose_demo", "sync"] };
}
const { sessions, output, sync, standard, standardAdmin } = process.argv[2] === "--compose"
  ? composeSessions()
  : JSON.parse(fs.readFileSync(0, "utf8"));
const button = (page, name) => page.getByRole("button", { name, exact: true });
const click = (page, name) => button(page, name).first().click();
const errors = [];
async function enter(browser, session) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1010 } });
  page.setDefaultTimeout(6000);
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push(msg.text());
  });
  await page.route("**/*", (route) =>
    new URL(route.request().url()).origin === session.origin ? route.continue() : route.abort(),
  );
  await page.goto(session.origin);
  await page.fill("#code", session.code);
  await click(page, "Open console →");
  await page.getByText(/Previous UTC day hidden. Each group/).waitFor();
  assert.equal(await page.locator(".chart").count(), 0);
  return page;
}
async function shot(page, name) {
  if (output) await page.screenshot({ path: path.join(output, name + ".png"), fullPage: true });
}
async function check(browser) {
  const [author, reviewer, reader] = await Promise.all(sessions.map((s) => enter(browser, s)));
  if (standard) {
    const normal = await enter(browser, standard);
    for (const label of ["Audit", "Inspect receipts", "Decision log →"]) {
      assert.equal(await button(normal, label).count(), 0, label);
    }
    await normal.close();
    const admin = await enter(browser, standardAdmin);
    await click(admin, "Findings");
    await click(admin, "Inspect");
    await admin.getByLabel("Finding status").waitFor();
    assert.equal(await button(admin, "View decision trace").count(), 0, "Admin trace link");
    await admin.close();
    console.log("Verified standard reader and admin finding without audit shortcuts");
  }
  await shot(author, "overview");
  await author.getByText("Set up this team", { exact: true }).click();
  await author.getByText(/Enroll a test device/).waitFor();
  assert.equal(await reader.getByText("Set up this team").count(), 0);
  await reader.setViewportSize({ width: 390, height: 844 });
  await shot(reader, "mobile");
  assert.equal(await reader.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  assert.equal(await button(reader, "Reviews").count(), 0);
  await click(reader, "Policies");
  await reader.waitForSelector("table");
  assert.equal(await reader.locator("textarea").count(), 0);
  // Exercise an eligible prior day without changing the audit fixtures.
  await reader.route("**/rpc", async (route) => {
    const response = await route.fetch();
    const json = await response.json();
    json.metrics.last_24h = {
      events: 5, kiro_replays: 0, responses: { block: 5 },
      verdicts: { deny: 5, review: 0, error: 0 },
      hours: Array.from({length: 24}, (_, h) => ({ total: h ? 0 : 5, blocked: h ? 0 : 5 })),
    };
    await route.fulfill({ json });
  }, { times: 1 });
  await click(reader, "Overview");
  await reader.waitForSelector(".chart");
  await click(author, "Devices");
  await author.getByText("Installation reports").waitFor();
  // Simulate the device list before a team publishes its first revision.
  await reader.route("**/rpc", (route) => route.fulfill({
    json: { devices: [{ id: "new-device", active: true, status: "pending",
      target: null, baseline_target: null }] },
  }), { times: 1 });
  await click(reader, "Devices");
  await reader.getByText("new-device").waitFor();
  assert.equal(await reader.getByText("— / —", { exact: true }).count(), 2);
  await click(reader, "Policies");
  await reader.waitForSelector("table");
  await click(author, "Audit");
  await click(author, "Older →");
  await author.getByText("Page 2").waitFor();
  await author.selectOption("[name=response]", "block");
  await click(author, "Filter");
  await author.getByText("Page 1").waitFor();
  assert.equal(await author.locator("tbody .continue").count(), 0);
  await click(author, "Trace →");
  await author.getByText("Decision trace").waitFor();
  await click(author, "Close dialog");
  await click(author, "Access");
  await author.getByText("Human grants").waitFor();
  await click(author, "Policies");
  await author.getByText("Active team and organization controls", { exact: true }).waitFor();
  assert.equal(await author.getByLabel("Distribution").inputValue(), "Whole team");
  await author.getByLabel("Load Policy TOML").setInputFiles("examples/team-b-next.toml");
  await author.waitForFunction(() => document.querySelector("textarea").value.includes("B2"));
  const cases = fs.readFileSync("examples/acceptance.toml", "utf8");
  await author.locator("textarea").last().fill(cases.replace("allow", "deny"));
  await click(author, "Run simulation");
  await author.getByText(/Resolve all/).waitFor();
  assert.equal(await button(author, "Submit for review").count(), 0);
  await author.locator("textarea").last().fill(cases);
  await click(author, "Run simulation");
  await button(author, "Submit for review").waitFor();
  await shot(author, "plan");
  await click(author, "Submit for review");
  await click(author.locator("dialog"), "Submit for review");
  await author.getByText(/Submitted B2/).waitFor();
  await click(author, "Reviews");
  await click(author, "Inspect →");
  await button(author, "Withdraw proposal").waitFor();
  assert.equal(await button(author, "Run simulation").count(), 0);
  await click(reviewer, "Reviews");
  await click(reviewer, "Inspect →");
  assert.equal(await reviewer.locator("textarea").first().isEditable(), false);
  await reviewer.locator("textarea").last().fill(cases);
  await click(reviewer, "Run simulation");
  await click(reviewer, "Approve and publish");
  await click(reviewer.locator("dialog"), "Approve and publish");
  await reviewer.getByText(/Published B2/).waitFor();
  await click(reader, "↻ Refresh");
  await reader.getByText("B2", { exact: true }).waitFor();
  assert.equal(await reader.getByText("reviewer", { exact: true }).count(), 1);
  for (const stop of [false, true]) {
    const next = stop ? "B5" : "B3", fallback = stop ? "B6" : "B4";
    await click(author, "Policies");
  await author.getByText("Active team and organization controls", { exact: true }).waitFor();
    await author.getByLabel("Distribution").selectOption("Canary");
    await author.getByLabel("Canary devices").fill("workstation");
    const content = fs.readFileSync("examples/team-b-next.toml", "utf8");
    await author.getByLabel("Rollback TOML", { exact: true }).fill(content.replace("B2", fallback));
    await author.getByLabel("Policy TOML", { exact: true }).fill(content.replace("B2", next));
    await author.getByLabel("Labeled cases TOML", { exact: true }).fill(cases);
    await click(author, "Run simulation");
    await click(author, "Submit for review");
    await click(author.locator("dialog"), "Submit for review");
    await author.getByText("Submitted " + next, { exact: false }).waitFor();
    await click(reviewer, "Reviews");
    await click(reviewer, "Inspect →");
    await reviewer.getByText("Test only · workstation", { exact: true }).waitFor();
    await reviewer.getByLabel("Labeled cases TOML", { exact: true }).fill(cases);
    await click(reviewer, "Run simulation");
    await click(reviewer, "Approve canary");
    await click(reviewer.locator("dialog"), "Approve canary");
    await reviewer.getByText(/Waiting for current/).waitFor();
    assert.equal(await button(reviewer, "Promote to team").count(), 0);
    await click(reader, "↻ Refresh");
    await reader.getByText("Canary · " + next, { exact: true }).waitFor();
    assert.equal(await button(reader, "Abort canary").count(), 0);
    assert.equal(await reader.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    if (!stop) {
      const installed = execFileSync(sync[0], sync.slice(1), {timeout: 10000});
      assert.equal(JSON.parse(installed).revision, next);
      await click(author, "↻ Refresh");
      await author.getByText(/different administrator/).waitFor();
      assert.equal(await button(author, "Promote to team").count(), 0);
      await click(reviewer, "↻ Refresh");
      await button(reviewer, "Promote to team").waitFor();
      await shot(reviewer, "canary");
    }
    const finish = stop ? "Abort canary" : "Promote to team";
    await click(reviewer, finish);
    await click(reviewer.locator("dialog"), finish);
    await reviewer.getByText("Team policy · " + (stop ? fallback : next), { exact: false }).waitFor();
  }
  for (const p of [author, reviewer, reader]) {
    await click(p, "End session");
    await p.getByText(/Session ended/).waitFor();
    assert.equal(await p.evaluate(() => localStorage.length + sessionStorage.length), 0);
  }
  assert.deepEqual(errors, []);
  console.log("Browser exercise passed · reader, audit, trace, draft, independent publication, canary, promotion, abort, logout");
}
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || "chromium",
    headless: true,
  });
  try {
    await check(browser);
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
