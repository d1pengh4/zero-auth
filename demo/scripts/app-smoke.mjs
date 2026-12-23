// Drive app.html: real-mail failure paths and the full test-mode flow with a fixture mail.
import { chromium } from "playwright";
const [, , shot] = process.argv;
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1000, height: 1300 } });
page.on("pageerror", (e) => console.log("[pageerror]", e.message));
const load = async (q) => { await page.goto(`http://localhost:5199/app.html${q}`); await page.waitForFunction(() => window.zeroReady); };
const facts = async () => (await page.textContent("#facts")).replace(/\s+/g, " ") + " | " + ((await page.textContent("#problems")) || "").replace(/\s+/g, " ").slice(0, 160);

await load("");
await page.setInputFiles("#file", process.env.REAL_EML);
await page.waitForFunction(() => !document.querySelector("#facts").textContent.includes("확인 중"), null, { timeout: 60000 });
console.log("real mail   :", await facts());

await load("?fixtures=1");
await page.setInputFiles("#file", "../fixtures/student.eml");
await page.waitForSelector("#btn-test:not([hidden])", { timeout: 60000 });
console.log("fixture mail:", await facts());
await page.click("#btn-test");
await page.waitForFunction(() => document.querySelector("#result .verdict") || /실패/.test(document.querySelector("#progress").textContent), null, { timeout: 300000 });
console.log("result      :", (await page.textContent("#result")).replace(/\s+/g, " "), "|", await page.textContent("#progress"));
await page.screenshot({ path: shot, fullPage: true });
await browser.close();
