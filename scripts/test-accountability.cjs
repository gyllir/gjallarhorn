/* SPDX-FileCopyrightText: 2026 Ronny Fauth
 * SPDX-License-Identifier: MPL-2.0 */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const { sessions, id } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
  try {
    for (const [role, { origin, code }] of Object.entries(sessions)) {
      const page = await browser.newPage();
      const errors = [];
      page.setDefaultTimeout(5000);
      page.on("pageerror", e => errors.push(e.message));
      page.on("response", r => { if (!r.ok()) errors.push(String(r.status())); });
      await page.route("**/*", route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
      await page.goto(origin);
      const click = name => page.getByRole("button", { name, exact: true }).first().click();
      await page.fill("#code", code);
      await click("Open console →");
      await page.waitForSelector("nav button");
      const tabs = await page.locator("nav button").allTextContents();
      if (role === "platform") {
        assert.deepEqual(tabs.sort(), ["Intelligence", "Policies", "Reviews"]);
        await page.waitForSelector("#sync:text('Updated')");
        assert.ok(!(await page.locator("body").innerText()).includes(id));
        await click("Policies");
        await page.locator(".editor textarea").first().waitFor();
        await click("Reviews");
        await page.getByText("Review queue", { exact: true }).waitFor();
      } else {
        assert.deepEqual(tabs, ["Findings"]);
        await page.getByLabel("Request ID").fill(id);
        await click("Look up request");
        await page.getByText("confirmed", { exact: true }).first().waitFor();
        await click("Manage finding");
        await page.getByLabel("Rationale").fill("Reconcile signed exception with independent host evidence.");
        await click("Open finding");
        await page.getByRole("cell", { name: "open", exact: true }).waitFor();
        await click("Inspect");
        await click("View decision trace");
        await page.getByText("Decision trace", { exact: true }).waitFor();
      }
      assert.deepEqual(errors, []);
      await page.close();
    }
    console.log("Verified policy-only and responder-only sessions, lookup and triage");
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
