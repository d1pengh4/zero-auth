/** A demo service integrating ZERO Connect. In production the challenge and verification live on the server. */
import "./polyfill";
import { verifyPass, type Registry } from "../../sdk/src/index.js";
import { zeroConnect } from "./zero-connect";
import { connectLog } from "./enroll-client";

const $ = (id: string) => document.getElementById(id)!;
const testMode = new URLSearchParams(location.search).has("fixtures");
// the wallet lives on the ZERO origin; in local dev that is localhost:5199 so a 127.0.0.1 service is a different origin
const walletOrigin = location.hostname === "127.0.0.1" ? "http://localhost:5199" : location.origin;
const walletUrl = `${walletOrigin}/connect.html${testMode ? "?fixtures=1" : ""}`;
$("origin").textContent = `이 서비스의 scope: ${location.origin}`;

$("zero-btn").addEventListener("click", async () => {
  const challenge = crypto.randomUUID(); // server-issued in production
  $("result").innerHTML = `<p class="muted">ZERO 창에서 허용을 눌러 주세요…</p>`;
  try {
    const proof = await zeroConnect({ challenge, accept: ["university"], walletUrl });
    const log = await connectLog(async () => [], [] as Registry);
    const r = await verifyPass(proof, { scope: location.origin, challenge, roots: await log.roots(), accept: ["university"] });
    $("result").innerHTML = r.valid
      ? `<div class="verdict ok"><h3>✅ 대학생 인증 완료</h3><p>${r.domain ?? "한국 대학 (기관 비공개)"}</p><div class="meta">회원 식별값 ${r.nullifier.slice(0, 18)}… · 저장되는 개인정보 0바이트</div></div>`
      : `<div class="verdict bad"><h3>❌ 거부</h3><p>${r.reason}</p></div>`;
  } catch (e) {
    $("result").innerHTML = `<div class="verdict bad"><h3>인증 안 됨</h3><p>${(e as Error).message}</p></div>`;
  }
});
(window as any).zeroReady = true;
