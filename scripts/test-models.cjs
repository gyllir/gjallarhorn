/* SPDX-FileCopyrightText: 2026 Ronny Fauth
 * SPDX-License-Identifier: MPL-2.0 */
const { chromium } = require("playwright");
const fs = require("node:fs");
const assert = require("node:assert/strict");
const { origin, code, output, reviewer, exportPath } = JSON.parse(fs.readFileSync(0, "utf8"));
(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
  try {
    const p = await browser.newPage({ viewport: { width: 1380, height: 940 } });
    p.setDefaultTimeout(5000);
    const errors = [];
    p.on("pageerror", (e) => errors.push(e.message));
    const prompts = [];
    p.on("dialog", (d) => {
      prompts.push(d.message());
      return d.accept();
    });
    p.on("response", (r) => {
      if (!r.ok()) errors.push(String(r.status()));
    });
    await p.route("**/*", (route) =>
      new URL(route.request().url()).origin === origin ? route.continue() : route.abort(),
    );
    const button = (name) => p.getByRole("button", { name, exact: true }).first();
    const click = (name) => button(name).click();
    const shot = async (name) => {
      if (output) await p.screenshot({ path: output + "/" + name + ".png", fullPage: true });
    };
    await p.goto(origin);
    await p.fill("#code", code);
    await click("Open console →");
    await click("Audit");
    await click("Trace →");
    await click("Manage finding");
    await p.getByLabel("Rationale").fill("Confirm the maintenance window.");
    await click("Open finding");
    await click("Inspect");
    await p.getByLabel("Finding status").selectOption("investigating");
    await p.getByLabel("Priority").selectOption("critical");
    await p.getByLabel("Rationale").fill("Checking with the service owner.");
    await click("Save update");
    await p.getByRole("cell", { name: "investigating", exact: true }).waitFor();
    await click("Needs attention · 1");
    await p.getByRole("button", { name: "Needs attention · 1", pressed: true }).waitFor();
    await p.getByRole("cell", { name: "investigating", exact: true }).waitFor();
    await shot("findings");
    await click("Inspect");
    await p.getByLabel("Finding status").selectOption("accepted");
    const duration = p.getByLabel("Acceptance duration in hours");
    assert.equal(await duration.inputValue(), "");
    await p.getByLabel("Rationale").fill("Wait for the maintenance window.");
    await click("Save update");
    await duration.waitFor();
    await duration.fill("1");
    await click("Save update");
    await button("Needs attention · 0").waitFor();
    assert(prompts.some((s) => s.includes("risk acceptance period")));
    await click("Needs attention · 0");
    await p.getByText("No findings on this page.").waitFor();
    await click("Devices");
    await click("pilot-1");
    await p.locator("dialog").getByText("pilot-0").waitFor();
    await shot("agent");
    await click("Close dialog");
    await click("Organization");
    await p.getByText("Team evidence", { exact: true }).waitFor();
    await p.getByRole("cell", { name: "Payments", exact: true }).first().waitFor();
    assert.equal(await button("Test scope").count(), 0);
    await shot("organization");
    await click("Intelligence");
    await p.getByText("git.status.s", { exact: true }).waitFor();
    await shot("intelligence");
    await click("Test scope");
    await p.getByLabel("Exact working directory").fill("/workspace");
    await click("Prepare test cases");
    await click("Open policy editor");
    await p.getByText("Scoped example", { exact: true }).waitFor();
    assert.match(await p.locator(".editor textarea").nth(1).inputValue(), /subdirectory/);
    await click("AI & Models");
    await p.getByText("Model routing", {exact:true}).waitFor();
    await click("Add profile");
    const modal = p.locator("dialog");
    await modal.getByLabel("Profile name").fill("critical");
    const effort = modal.getByLabel("Reasoning effort");
    assert(await effort.isDisabled());
    await modal.getByLabel("Model or deployment").selectOption("demo-reasoning");
    await effort.selectOption("high");
    await modal.getByLabel("Prompt template").selectOption("compact-v1");
    assert(await modal.getByLabel("Temperature").isDisabled());
    await modal.getByLabel("Daily limit").fill("10");
    await modal.getByLabel("Prompt guidance").fill("Explain the recovery options.");
    await shot("profile");
    await click("Keep in draft");
    await click("Configure");
    await modal.getByLabel("Shadow profile").selectOption("critical");
    await modal.getByLabel("Reserve for shadow").fill("0.5");
    await shot("shadow");
    await click("Keep in draft");
    await click("Review changes");
    await modal.getByText("Payments · routing or budget changed").click();
    await modal.getByText(/Shadow · critical · demo-reasoning/).waitFor();
    await shot("impact");
    await click("Submit for review");
    await click("Review proposal");
    assert.equal(await button("Approve revision 2").count(), 0);
    await button("Withdraw proposal").waitFor();
    await click("Close dialog");
    const q = await browser.newPage({ viewport: { width: 1380, height: 940 } });
    q.setDefaultTimeout(5000);
    await q.route("**/*", (route) =>
      new URL(route.request().url()).origin === reviewer.origin ? route.continue() : route.abort(),
    );
    await q.goto(reviewer.origin);
    await q.fill("#code", reviewer.code);
    const peerClick = (name) => q.getByRole("button", { name, exact: true }).first().click();
    await peerClick("Open console →");
    await peerClick("AI & Models");
    await peerClick("Review proposal");
    await q.locator("dialog").getByText("Payments · routing or budget changed").click();
    if (output) await q.screenshot({ path: output + "/review.png" });
    await peerClick("Approve revision 2");
    await q.getByText("Proposal approved.").waitFor();
    await q.close();
    await click("Audit");
    await click("AI & Models");
    await p.getByText("approved", { exact: true }).first().waitFor();
    await p.getByLabel("Compare with").selectOption("standard");
    await p.getByLabel("First profile").selectOption("critical");
    const inputs = p.getByLabel("Synthetic cases only · up to ten lines");
    const initial = await inputs.inputValue();
    await inputs.fill("allow cat one.txt\ndeny cat two.txt");
    await click("Check inputs locally");
    await modal
      .getByText(
        /critical · 1 distinct input for 2 cases · Conflicting expected verdicts on lines 1, 2/,
      )
      .waitFor();
    await modal.getByText(/standard · 2 distinct inputs for 2 cases/).waitFor();
    if (output) await p.screenshot({ path: output + "/overlap.png" });
    await click("Inspect action data");
    await modal.locator("pre").nth(1).waitFor();
    assert(!(await modal.locator("pre").first().innerText()).includes("one.txt"));
    assert.equal(JSON.parse(await modal.locator("pre").nth(1).innerText()).command, "cat one.txt");
    await modal.getByLabel("Sample line").selectOption("2");
    assert.equal(await modal.locator("pre").count(), 0);
    await click("Inspect action data");
    await modal.getByText(/cat two.txt/).waitFor();
    await click("Close dialog");
    await inputs.fill(initial);
    await click("Evaluate saved profiles");
    await p.getByText("standard · 3 / 3").waitFor();
    const consent = prompts.find((s) => s.includes("synthetic cases?"));
    assert(consent.includes("https://eu.example.invalid"));
    assert(consent.includes("Reduced analysis") && consent.includes("FULL COMMAND"));
    assert(!consent.includes("git status"));
    await click("Read");
    await modal.getByText("This answer comes from a fixture.").waitFor();
    await click("Close dialog");
    await p.getByLabel("Explanation rating").first().selectOption("Unclear");
    const downloaded = p.waitForEvent("download");
    await click("Export ratings and metrics");
    const payload = fs.readFileSync(await (await downloaded).path(), "utf8");
    fs.writeFileSync(exportPath, payload, { flag: "wx", mode: 0o600 });
    const report = JSON.parse(payload);
    assert(report.complete && report.measurements.length === 6);
    assert.equal(report.measurements[0].rating, "Unclear");
    assert.equal(report.measurements[0].template, "compact-v1");
    assert(
      !payload.includes("git status") && !payload.includes("This answer comes from a fixture."),
    );
    await shot("lab");
    await click("Overview");
    await p.getByText(/Previous UTC day hidden. Each group/).waitFor();
    assert.equal(await p.getByText("Model gateway · today UTC").count(), 0);
    await shot("usage");
    await click("AI & Models");
    await p.locator("#refresh").click();
    await p.getByText(/Live activity and exact spending are private/).waitFor();
    assert.equal(await p.getByText(/Usage today|Shadow comparisons|No pending fallback/).count(), 0);
    await shot("models");
    for (const width of [1380, 390]) {
      await p.setViewportSize({ width, height: 900 });
      assert(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    await shot("mobile");
    await click("Inspect");
    await click("Restore as draft");
    assert(await button("Review changes").isEnabled());
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
