/**
 * Record the ZERO demo video. Proofs are generated for real in the browser; long waits are
 * marked with an on-screen "fast-forward" badge and sped up afterwards by make-video.sh.
 *
 *   node scripts/record.mjs <out-dir>
 */
import { chromium } from "playwright";
import { mkdirSync, writeFileSync, readdirSync, renameSync } from "node:fs";

const OUT = process.argv[2] ?? "video";
mkdirSync(OUT, { recursive: true });
const W = 1600, H = 900;

const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: W, height: H }, deviceScaleFactor: 1, recordVideo: { dir: OUT, size: { width: W, height: H } } });
const page = await context.newPage();
page.on("pageerror", (e) => console.log("[pageerror]", e.message));

const t0 = Date.now();
const marks = []; // [start, end] seconds of sped-up segments
const now = () => (Date.now() - t0) / 1000;
const pause = (ms) => page.waitForTimeout(ms);

await page.goto("http://localhost:5199/");
await page.waitForFunction(() => window.zeroReady);
await page.addStyleTag({ content: `
  #ff { position: fixed; top: 110px; right: 40px; z-index: 50; background: #f59e0b; color: #111; font: 700 18px 'Noto Sans KR';
        padding: 8px 16px; border-radius: 999px; display: none; box-shadow: 0 6px 24px rgba(0,0,0,.4); }
  #card { position: fixed; inset: 0; z-index: 100; background: rgba(8,10,14,.96); display: grid; place-items: center; text-align: center;
          font-family: 'Noto Sans KR'; color: #e8ebf2; transition: opacity .6s; }
  #card h1 { font-size: 64px; margin: 0 0 12px; letter-spacing: 4px; }
  #card h2 { font-size: 28px; margin: 0 0 28px; font-weight: 500; color: #a5b4fc; }
  #card p { font-size: 22px; color: #8a92a6; margin: 8px 0; }
  #card ul { list-style: none; padding: 0; font-size: 26px; line-height: 2; text-align: left; display: inline-block; }
  #card b { color: #22d3ee; }
  .cursor-dot { position: fixed; width: 22px; height: 22px; border-radius: 50%; background: rgba(124,92,255,.55); border: 2px solid #fff;
                pointer-events: none; z-index: 90; transform: translate(-50%,-50%); transition: left .5s ease, top .5s ease; }
`});
await page.evaluate(() => {
  document.body.insertAdjacentHTML("beforeend", `<div id="ff">⏩ 빨리 감기 · 실제 증명 생성 중</div><div class="cursor-dot" id="cur" style="left:800px;top:600px"></div>`);
});

async function card(html, ms) {
  await page.evaluate((h) => { document.body.insertAdjacentHTML("beforeend", `<div id="card"><div>${h}</div></div>`); }, html);
  await pause(ms);
  await page.evaluate(() => { const c = document.getElementById("card"); c.style.opacity = "0"; setTimeout(() => c.remove(), 600); });
  await pause(700);
}

/** Move the visible cursor to an element, then click it. */
async function click(selector) {
  const box = await page.locator(selector).boundingBox();
  await page.evaluate(([x, y]) => { const c = document.getElementById("cur"); c.style.left = x + "px"; c.style.top = y + "px"; }, [box.x + box.width / 2, box.y + box.height / 2]);
  await pause(650);
  await page.click(selector);
}

/** Click a button that triggers proving and fast-forward until the verdict appears. */
async function proveAndWait(selector) {
  await click(selector);
  await pause(1200);
  const start = now();
  await page.evaluate(() => (document.getElementById("ff").style.display = "block"));
  await page.waitForSelector(".verdict", { timeout: 300000 });
  await page.evaluate(() => (document.getElementById("ff").style.display = "none"));
  marks.push([start, now()]);
}

// 1. intro
console.log("step 1", now().toFixed(1));
await card(`<h1>ZERO</h1><h2>개인정보를 주지 않고 신원을 증명합니다</h2><p>이메일 · 이름 · 학번 없이 “이 사람은 대학생이다”만</p>`, 3800);

// 2. student sign-up
console.log("step 2", now().toFixed(1));
await pause(2500);
await proveAndWait("#btn-prove");
await pause(5500);

// 3. same person tries again with another email (different capitalisation)
console.log("step 3", now().toFixed(1));
await proveAndWait("#btn-again");
await pause(5500);

// 4. beyond universities: employee, organization hidden
console.log("step 4", now().toFixed(1));
await click('#tabs button[data-scenario="employee"]');
await pause(2500);
await click('label.toggle:has(#opt-reveal)');
await pause(1500);
await proveAndWait("#btn-prove");
await pause(5500);

// 5. forgery attempt
console.log("step 5", now().toFixed(1));
await click('#tabs button[data-scenario="attack"]');
await page.evaluate(() => { const r = document.getElementById("opt-reveal"); if (!r.checked) r.click(); });
await pause(3500);
await click("#btn-prove");
await page.waitForSelector(".verdict");
await pause(5000);

// 6. outro
console.log("step 6", now().toFixed(1));
await card(`<h1>ZERO</h1><ul>
  <li>✓ 서비스가 저장하는 개인정보 <b>0바이트</b></li>
  <li>✓ 기관 협조 없이 기존 <b>DKIM 전자서명</b> 재활용</li>
  <li>✓ 대학 · 기업 · 공공기관 · 병원 <b>어디든 확장</b></li>
  <li>✓ 서버 검증 <b>약 20ms</b>, 중복 가입 자동 차단</li></ul>`, 5000);

const total = now();
await context.close();
await browser.close();

const webm = readdirSync(OUT).find((f) => f.endsWith(".webm") && f !== "raw.webm");
renameSync(`${OUT}/${webm}`, `${OUT}/raw.webm`);
writeFileSync(`${OUT}/marks.json`, JSON.stringify({ total, marks }, null, 2));
console.log("recorded", total.toFixed(1), "s; fast-forward segments:", marks.map(([a, b]) => `${a.toFixed(1)}-${b.toFixed(1)}`).join(", "));
