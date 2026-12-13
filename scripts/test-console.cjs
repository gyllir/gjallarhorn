const { chromium } = require("playwright");
const { strict: assert } = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { sessions, output } = JSON.parse(fs.readFileSync(0, "utf8"));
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
  await page.waitForSelector(".chart");
  return page;
}
async function shot(page, name) {
  if (output) await page.screenshot({ path: path.join(output, name + ".png"), fullPage: true });
}
async function check(browser) {
  const [author, reviewer, reader] = await Promise.all(sessions.map((s) => enter(browser, s)));
  await shot(author, "overview");
  await reader.setViewportSize({ width: 390, height: 844 });
  await shot(reader, "mobile");
  assert.equal(await reader.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  assert.equal(await button(reader, "Reviews").count(), 0);
  await click(reader, "Policies");
  await reader.waitForSelector("table");
  assert.equal(await reader.locator("textarea").count(), 0);
  await click(author, "Devices");
  await author.getByText("Installation reports").waitFor();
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
  for (const p of [author, reviewer, reader]) {
    await click(p, "End session");
    await p.getByText(/Session ended/).waitFor();
    assert.equal(await p.evaluate(() => localStorage.length + sessionStorage.length), 0);
  }
  assert.deepEqual(errors, []);
  console.log("Browser exercise passed · reader, audit, trace, draft, independent publication, logout");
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
