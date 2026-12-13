const { chromium } = require("playwright");
const { url, user, password, pin, port } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || "chromium",
    args: ["--ignore-certificate-errors-spki-list=" + pin],
    headless: true,
  });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    const origins = new Set([new URL(url).origin, "http://127.0.0.1:" + port]);
    await page.route("**/*", route => origins.has(new URL(route.request().url()).origin)
      ? route.continue() : route.abort());
    await page.goto(url);
    await page.fill("#username", user);
    await page.fill("#password", password);
    await page.click("#kc-login");
    await page.getByText("Return to the Gjallarhorn terminal.").waitFor();
  } finally {
    await browser.close();
  }
})().catch(() => { process.exitCode = 1; });
