// ZERO Connect end to end: enroll a Pass in the app, then two services on different origins sign in via the popup.
import { chromium } from "playwright";
const shot = process.argv[2];
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1000, height: 1100 } });
const log = (m) => console.log(m);
ctx.on("page", (p) => p.on("pageerror", (e) => log("[pageerror] " + e.message)));

// 1. create a Pass on the wallet origin (localhost)
const app = await ctx.newPage();
await app.goto("http://localhost:5199/app.html?fixtures=1");
await app.waitForFunction(() => window.zeroReady);
await app.setInputFiles("#file", "../fixtures/student.eml");
await app.waitForFunction(() => /테스트대학교/.test(document.querySelector("#facts")?.textContent ?? ""), null, { timeout: 60000 });
await app.click("#btn-prove");
await app.waitForSelector("#pass-panel:not([hidden])", { timeout: 300000 });
await app.click("#btn-enroll");
await app.waitForSelector("#services:not([hidden])", { timeout: 300000 });
log("enroll  : " + (await app.textContent("#pass-progress")));

// 2. two services on different origins
async function signIn(origin) {
  const svc = await ctx.newPage();
  await svc.goto(`${origin}/service.html?fixtures=1`);
  await svc.waitForFunction(() => window.zeroReady);
  const [popup] = await Promise.all([ctx.waitForEvent("page"), svc.click("#zero-btn")]);
  await popup.waitForSelector("#allow", { timeout: 60000 });
  const consent = (await popup.textContent("#view")).replace(/\s+/g, " ").slice(0, 160);
  const t0 = Date.now();
  await popup.click("#allow");
  await svc.waitForSelector("#result .verdict", { timeout: 120000 });
  log(`${origin}: consent="${consent}"`);
  log(`  -> ${(await svc.textContent("#result")).replace(/\s+/g, " ")} (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
  return svc;
}
const a = await signIn("http://127.0.0.1:5199");
await signIn("http://localhost:5199");
await a.screenshot({ path: shot });
await browser.close();
