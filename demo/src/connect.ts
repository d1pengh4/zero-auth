/**
 * ZERO Connect wallet popup. Holds the user's Pass (this origin's localStorage), asks for consent,
 * and returns a Pass proof bound to the *requesting page's origin*: the scope comes from the browser's
 * postMessage event.origin, so a phishing site can only ever get proofs for its own origin.
 */
import "./polyfill";
import { provePass, buildSet, type Registry, type ZeroPass } from "../../sdk/src/index.js";
import orgs from "../../registry/orgs.json";
import { connectLog } from "./enroll-client";

const $ = (id: string) => document.getElementById(id)!;
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const LABEL: Record<string, string> = { university: "대학", company: "기업", public: "공공기관", hospital: "병원" };
const registry = orgs as Registry;
const testMode = new URLSearchParams(location.search).has("fixtures");

function loadPass(): ZeroPass | undefined {
  try {
    const s = localStorage.getItem("zero-pass");
    return s ? JSON.parse(s) : undefined;
  } catch {
    return undefined;
  }
}

const opener = window.opener as Window | null;
if (!opener) $("view").innerHTML = `<p class="muted">이 창은 서비스의 "ZERO로 인증하기" 버튼으로 열어야 합니다.</p>`;
else opener.postMessage({ type: "zero:ready" }, "*");

window.addEventListener("message", async (ev) => {
  if (ev.source !== opener || ev.data?.type !== "zero:request") return;
  const origin = ev.origin; // the scope: decided by the browser, not by the request
  const req = ev.data as { challenge: string; accept?: string[]; revealDomain?: boolean; maxAgeDays?: number };
  const fail = (error: string) => opener!.postMessage({ type: "zero:error", error }, origin);
  const pass = loadPass();

  if (!pass) {
    $("view").innerHTML = `<h2>아직 ZERO Pass가 없습니다</h2>
      <p class="muted">기관 메일로 한 번만 등록하면 이후에는 어디서나 약 1초 만에 인증됩니다.</p>
      <a class="primary" style="text-align:center;text-decoration:none;padding:14px;border-radius:12px;display:block" href="/app.html${testMode ? "?fixtures=1" : ""}" target="_blank">ZERO Pass 만들기</a>`;
    return fail("No ZERO Pass on this device yet");
  }
  if (req.accept && !req.accept.includes(pass.category)) {
    $("view").innerHTML = `<h2>요청한 소속과 맞지 않습니다</h2><p class="muted">이 서비스는 ${req.accept.map((c) => LABEL[c] ?? c).join(", ")} 소속만 받습니다.</p>`;
    return fail("Category not accepted");
  }

  const canReveal = !!pass.domain;
  const reveal = (req.revealDomain ?? true) && canReveal;
  $("view").innerHTML = `
    <h2><span class="origin">${esc(origin)}</span><br/>이(가) 소속 확인을 요청합니다</h2>
    <div class="share">
      <div class="yes">${LABEL[pass.category] ?? pass.category} 소속이라는 사실</div>
      ${reveal ? `<div class="yes">기관: ${esc(pass.domain)}</div>` : `<div class="no">기관명 (비공개)</div>`}
      <div class="no">이메일 주소, 이름</div>
      <div class="no">다른 서비스와 연결할 수 있는 정보</div>
    </div>
    <div class="row"><button class="secondary" id="deny">거절</button><button class="primary" id="allow">허용</button></div>
    <p class="muted" id="status"></p>`;
  $("deny").onclick = () => { fail("Denied by user"); window.close(); };
  $("allow").onclick = async () => {
    ($("allow") as HTMLButtonElement).disabled = true;
    const t0 = performance.now();
    $("status").textContent = "증명 생성 중…";
    try {
      const reg = testMode ? (await import("../../fixtures/test-registry.json")).default as Registry : registry;
      const log = await connectLog(async () => [await buildSet(reg, pass.category)], reg);
      const proof = await provePass(pass, {
        scope: origin, challenge: req.challenge, revealDomain: reveal, threads: 1,
        leaves: await log.leaves(pass.category),
        minTimestamp: req.maxAgeDays ? Math.floor(Date.now() / 1000) - req.maxAgeDays * 86400 : 0,
      });
      $("status").textContent = `완료 (${((performance.now() - t0) / 1000).toFixed(1)}s)`;
      opener!.postMessage({ type: "zero:proof", proof }, origin);
      setTimeout(() => window.close(), 400);
    } catch (e) {
      $("status").textContent = `실패: ${(e as Error).message}`;
      fail((e as Error).message);
    }
  };
});
(window as any).zeroReady = true;
