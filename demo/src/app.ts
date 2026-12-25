import "./polyfill";
import {
  prove, verify, preload, inspectEmail, buildSet, newDeviceSecret, decodePublicInputs,
  enroll, provePass, verifyPass,
  type EmailInspection, type Registry, type RegistrySet, type ZeroProof, type ZeroPass,
} from "../../sdk/src/index.js";
import orgs from "../../registry/orgs.json";
import { connectLog, type LogClient } from "./enroll-client";

const testMode = new URLSearchParams(location.search).has("fixtures");
// fixtures mode uses the fictional demo organizations' registry end to end
const registry = (testMode ? (await import("../../fixtures/test-registry.json")).default : orgs) as Registry;
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const threads = Math.min(navigator.hardwareConcurrency || 4, 8);
// a real service would issue these; here the page plays both roles
const SCOPE = "zero-app.local";
const CATEGORY_LABEL: Record<string, string> = { university: "대학", company: "기업", public: "공공기관", hospital: "병원", test: "테스트(미등록 키)" };

let raw: Uint8Array | undefined;
let info: EmailInspection | undefined;
let lastProof: ZeroProof | undefined;
const sets = new Map<string, RegistrySet>();

// dev only: ?fixtures=1 answers DNS for the fictional demo organizations so the flow can be tested end to end
if (testMode) {
  const { default: dns } = await import("../../fixtures/test-dns.json");
  const realFetch = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, location.href);
    const name = url.searchParams.get("name");
    if (name && name in dns) {
      return new Response(JSON.stringify({ Status: 0, Answer: [{ name, type: 16, data: (dns as Record<string, string>)[name] }] }));
    }
    return realFetch(input, init);
  };
}

preload({ threads }).catch(() => {});

const drop = $("drop");
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => {
  e.preventDefault();
  drop.classList.remove("over");
  const f = e.dataTransfer?.files[0];
  if (f) load(f);
});
$<HTMLInputElement>("file").addEventListener("change", (e) => {
  const f = (e.target as HTMLInputElement).files?.[0];
  if (f) load(f);
});

const fact = (label: string, value: string, cls = "") => `<div class="fact ${cls}"><span>${label}</span><b>${value}</b></div>`;
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

async function load(file: File) {
  raw = new Uint8Array(await file.arrayBuffer());
  $("inspect").hidden = false;
  $("result-panel").hidden = true;
  $("facts").innerHTML = fact("상태", "DKIM 서명 확인 중…");
  $("problems").innerHTML = "";
  try {
    info = await inspectEmail(raw, { registry });
  } catch (e) {
    $("facts").innerHTML = fact("상태", "분석 실패", "bad");
    $("problems").innerHTML = `<ul><li>${esc((e as Error).message)}</li></ul>`;
    return;
  }
  renderInspection(info);
}

function renderInspection(i: EmailInspection) {
  const registered = i.matches.length > 0;
  $("facts").innerHTML = [
    fact("기관 도메인", esc(i.domain || "?")),
    fact("DKIM 키", i.selector ? `${esc(i.selector)} · ${i.keyBits}비트` : "-", i.keyBits === 1024 ? "warn" : ""),
    fact("레지스트리", registered ? i.matches.map((m) => `${esc(m.organization)} (${CATEGORY_LABEL[m.category] ?? m.category})`).join(", ") : "미등록", registered ? "ok" : "warn"),
    fact("서명된 헤더", i.signedHeaderBytes ? `${i.signedHeaderBytes}바이트 · ${i.signedHeaderBytes > 1527 ? "너무 김" : i.large ? "대형 회로 (증명 약 2배)" : "표준 회로"}` : "-", i.signedHeaderBytes > 1527 ? "bad" : i.large ? "warn" : ""),
    fact("서명 시각 (t=)", i.signedAt ? new Date(i.signedAt * 1000).toLocaleString("ko-KR", { dateStyle: "short", timeStyle: "short" }) : "없음 (최근성 증명 불가)", i.signedAt ? "" : "warn"),
  ].join("");

  const blocking = i.problems;
  const shown = registered ? blocking : [...blocking, "not in the registry"];
  $("problems").innerHTML = shown.length
    ? `<ul>${shown.map((p) => `<li>${esc(explain(p))}</li>`).join("")}</ul>` +
      (!registered && !blocking.length ? `<small>레지스트리 등록 요청에 필요한 정보: <code>${esc(i.selector)}._domainkey.${esc(i.domain)}</code> (${i.keyBits}비트). 키는 공개 정보이며 메일 내용은 필요 없습니다.</small>` : "")
    : "";

  const select = $<HTMLSelectElement>("opt-set");
  const cats = registered ? [...new Set(i.matches.map((m) => m.category))] : ["test"];
  select.innerHTML = cats.map((c) => `<option value="${c}">${CATEGORY_LABEL[c] ?? c}</option>`).join("");
  const fresh = $<HTMLInputElement>("opt-fresh");
  fresh.disabled = !i.signedAt;
  fresh.checked = !!i.signedAt;

  $<HTMLButtonElement>("btn-prove").hidden = !registered;
  $<HTMLButtonElement>("btn-prove").disabled = blocking.length > 0;
  $<HTMLButtonElement>("btn-test").hidden = registered || blocking.length > 0;
}

function explain(p: string) {
  if (/not in the registry/.test(p)) return "이 기관의 메일 서명 키가 아직 ZERO 레지스트리에 없습니다.";
  if (/too long/.test(p)) return p.replace(/.*\((\d+) bytes.*/, "서명된 헤더가 너무 깁니다($1바이트). 제목을 짧게 해서 다시 보내 주세요.");
  if (/simple header canonicalization/.test(p)) return "이 메일 서버의 서명 방식(simple 정규화)은 아직 지원하지 않습니다.";
  if (/No DKIM signature/.test(p)) return `발신 도메인의 DKIM 서명이 없습니다. 기관 계정에서 직접 보낸 메일인지 확인해 주세요. (${p})`;
  if (/DKIM verification failed/.test(p)) return "DKIM 서명 검증에 실패했습니다. 메일이 전달·수정되었거나 키가 교체되었을 수 있습니다.";
  return p;
}

async function setFor(category: string): Promise<RegistrySet> {
  if (category === "test") {
    // a set containing only this mail's key: proves the pipeline works, but anyone could build such a set
    const ad: Registry = [{ domain: info!.domain, name: `${info!.domain} (미등록)`, category: "test", keys: [{ selector: info!.selector, bits: info!.keyBits as 1024 | 2048, keyHash: info!.keyHash! }] }];
    return buildSet(ad, "test");
  }
  let s = sets.get(category);
  if (!s) sets.set(category, (s = await buildSet(registry, category)));
  return s;
}

async function run(category: string) {
  if (!raw || !info) return;
  const buttons = [$<HTMLButtonElement>("btn-prove"), $<HTMLButtonElement>("btn-test")];
  buttons.forEach((b) => (b.disabled = true));
  const progress = $("progress");
  const reveal = $<HTMLInputElement>("opt-reveal").checked;
  const fresh = $<HTMLInputElement>("opt-fresh").checked;
  const anon = $<HTMLInputElement>("opt-anon").checked;
  const challenge = crypto.randomUUID();
  const now = Math.floor(Date.now() / 1000);
  const t0 = performance.now();
  const tick = setInterval(() => (progress.textContent = `증명 생성 중… ${((performance.now() - t0) / 1000).toFixed(1)}s`), 100);
  try {
    const set = await setFor(category);
    const secret = anon ? (localStorage.getItem("zero-secret") ?? newDeviceSecret()) : undefined;
    if (secret) try { localStorage.setItem("zero-secret", secret); } catch {}
    lastProof = await prove(raw, {
      scope: SCOPE, challenge, set, revealDomain: reveal, inspection: info, threads,
      minTimestamp: fresh ? now - 30 * 86400 : 0, anonymousSecret: secret,
    });
    clearInterval(tick);
    const took = ((performance.now() - t0) / 1000).toFixed(1);
    const v0 = performance.now();
    const r = await verify(lastProof, { scope: SCOPE, challenge, accept: [set], registry, allowAnonymous: true, maxAgeDays: fresh ? 30 : undefined, now });
    const vms = (performance.now() - v0).toFixed(0);
    progress.textContent = `증명 ${took}s · 검증 ${vms}ms`;

    $("result-panel").hidden = false;
    lastCategory = category;
    $("pass-panel").hidden = !r.valid;
    const label = r.organization ?? r.domain ?? `${CATEGORY_LABEL[r.category ?? ""] ?? r.category} 소속 (기관 비공개)`;
    $("result").innerHTML = r.valid
      ? `<div class="verdict ${category === "test" ? "dup" : "ok"}"><h3>${category === "test" ? "⚠️ 테스트 증명 성공" : "✅ 인증 완료"}</h3><p>${esc(label)}${r.freshSince ? " · 최근 30일 내 활성 계정" : ""}${r.mode === "anonymous" ? " · 익명 가명" : ""}</p>
         <div class="meta">${category === "test" ? "레지스트리에 없는 키라 실제 서비스는 이 증명을 받지 않습니다. 파이프라인 동작 확인용입니다." : "서비스가 저장하는 개인정보 0바이트"}</div></div>`
      : `<div class="verdict bad"><h3>❌ 검증 실패</h3><p>${esc(r.reason ?? "")}</p></div>`;
    const out = decodePublicInputs(lastProof.publicInputs);
    $("public").textContent = JSON.stringify({
      집합루트: out.registryRoot, 기관: out.revealDomain ? out.domain : "(비공개)", 최근성: out.minTimestamp ? new Date(out.minTimestamp * 1000).toISOString() + " 이후" : "(주장 안 함)",
      모드: out.anonymous ? "anonymous" : "unique", nullifier: out.nullifier, 이메일주소: "포함 안 됨", 증명크기: `${Math.round((lastProof.proof.length * 3) / 4 / 1024)}KB`,
    }, null, 2);
  } catch (e) {
    clearInterval(tick);
    progress.textContent = `실패: ${(e as Error).message}`;
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}

// ---- ZERO Pass: in-page stand-in for the public enrollment log
let lastCategory = "";
let passLog: LogClient | undefined;
let pass: ZeroPass | undefined;

$("btn-enroll").addEventListener("click", async () => {
  if (!raw || !info) return;
  const btn = $<HTMLButtonElement>("btn-enroll");
  btn.disabled = true;
  const progress = $("pass-progress");
  const t0 = performance.now();
  const tick = setInterval(() => (progress.textContent = `등록 증명 생성 중… ${((performance.now() - t0) / 1000).toFixed(1)}s`), 100);
  try {
    const set = await setFor(lastCategory);
    passLog ??= await connectLog(async () => [set], registry);
    const e = await enroll(raw, { set, inspection: info, revealDomain: $<HTMLInputElement>("opt-reveal").checked, threads });
    const r = await passLog.enroll(e.proof, e.commitment);
    clearInterval(tick);
    if (!r.ok) { progress.textContent = `등록 실패: ${r.reason}`; return; }
    pass = e.pass;
    try { localStorage.setItem("zero-pass", JSON.stringify(pass)); } catch {}
    progress.textContent = `✓ 등록 완료 (${((performance.now() - t0) / 1000).toFixed(1)}s, ${passLog.kind === "in-page" ? "페이지 내 데모 로그" : "공개 등록 로그"}). 이제 메일 없이 가입해 보세요`;
    $("services").hidden = false;
    $("passlog").hidden = false;
  } catch (err) {
    clearInterval(tick);
    progress.textContent = `실패: ${(err as Error).message}`;
  } finally {
    btn.disabled = false;
  }
});

$("services").addEventListener("click", async (ev) => {
  const b = (ev.target as HTMLElement).closest("button") as HTMLButtonElement | null;
  if (!b || !pass || !passLog) return;
  b.disabled = true;
  const scope = b.dataset.scope!;
  const challenge = crypto.randomUUID();
  const t0 = performance.now();
  try {
    const p = await provePass(pass, { scope, challenge, leaves: await passLog.leaves(pass.category), threads });
    const ms = performance.now() - t0;
    const r = await verifyPass(p, { scope, challenge, roots: await passLog.roots() });
    const row = `<tr><td>${esc(b.textContent!.replace(" 가입", ""))}</td><td>${(ms / 1000).toFixed(2)}s</td><td>${r.valid ? r.nullifier.slice(0, 14) + "…" : "-"}</td>
      <td class="${r.valid ? "ok" : "bad"}">${r.valid ? `✓ ${esc(r.domain ?? (CATEGORY_LABEL[r.category] ?? r.category) + " 소속")}` : esc(r.reason)}</td></tr>`;
    $("passlog").querySelector("tbody")!.insertAdjacentHTML("beforeend", row);
  } catch (err) {
    $("pass-progress").textContent = `실패: ${(err as Error).message}`;
  } finally {
    b.disabled = false;
  }
});

$("btn-prove").addEventListener("click", () => run($<HTMLSelectElement>("opt-set").value));
$("btn-test").addEventListener("click", () => run("test"));
$("btn-download").addEventListener("click", () => {
  if (!lastProof) return;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(lastProof)], { type: "application/json" }));
  a.download = "zero-proof.json";
  a.click();
});
(window as any).zeroReady = true;
