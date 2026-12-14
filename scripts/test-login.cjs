/* SPDX-FileCopyrightText: 2026 Ronny Fauth
 * SPDX-License-Identifier: MPL-2.0 */
const { chromium } = require("playwright");
const { url, user, password, pin, port } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
let stage = 10;
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || "chromium",
    args: ["--ignore-certificate-errors-spki-list=" + pin],
    headless: true,
  });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(20000);
    const origins = new Set([new URL(url).origin, "http://127.0.0.1:" + port]);
    await page.route("**/*", route => origins.has(new URL(route.request().url()).origin)
      ? route.continue() : route.abort());
    stage = 11;
    await page.goto(url, {waitUntil: "domcontentloaded"});
    stage = 12;
    await page.fill("#username", user);
    await page.fill("#password", password);
    stage = 13;
    await page.click("#kc-login");
    stage = 14;
    await page.getByText("Return to the Gjallarhorn terminal.").waitFor();
  } finally {
    await browser.close();
  }
})().catch((error) => {
  // Avoid leaking URLs, authorization codes and form contents on failure.
  const failure = String(error).match(/net::ERR_[A-Z_]+/)?.[0]
    || (error.name === "TimeoutError" ? "timeout" : "browser error");
  console.error(failure);
  process.exitCode = stage;
});
