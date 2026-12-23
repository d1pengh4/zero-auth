import "./polyfill";
import { prove, verify, preload, buildSet, decodePublicInputs, type Registry, type RegistrySet, type ZeroProof } from "../../sdk/src/index.js";
import registryJson from "../../fixtures/test-registry.json";
import dns from "../../fixtures/test-dns.json";
import studentEml from "../../fixtures/student.eml?raw";
import studentUpperEml from "../../fixtures/student-upper.eml?raw";
import employeeEml from "../../fixtures/employee.eml?raw";

// Demo organizations are fictional, so answer their DNS-over-HTTPS lookups from the fixture records.
const realFetch = window.fetch.bind(window);
window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, location.href);
  const name = url.searchParams.get("name");
  if (name && name in dns) {
    const body = { Status: 0, Answer: [{ name, type: 16, data: (dns as Record<string, string>)[name] }] };
    return new Response(JSON.stringify(body), { headers: { "content-type": "application/dns-json" } });
  }
  return realFetch(input, init);
};

const registry = registryJson as Registry;
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const threads = Math.min(navigator.hardwareConcurrency || 4, 8);

interface Scenario {
  service: string;
  scope: string;
  set: "university" | "company";
  eml: string;
  again?: string;
  tamper?: (eml: string) => string;
  caption: string;
  sub: string;
}

const SCENARIOS: Record<string, Scenario> = {
  student: {
    service: "캠퍼스마켓",
    scope: "campus-market.kr",
    set: "university",
    eml: studentEml,
    again: studentUpperEml,
    caption: "대학생 전용 중고거래 서비스에 가입합니다",
    sub: "서비스는 이메일도, 이름도, 학번도 받지 않습니다",
  },
  employee: {
    service: "직장인 라운지",
    scope: "worker-lounge.kr",
    set: "company",
    eml: employeeEml,
    caption: "대학뿐 아니라 기업·공공기관·병원 소속도 같은 방식으로",
    sub: "서비스는 '등록된 기업 재직자'라는 사실만 확인합니다",
  },
  attack: {
    service: "캠퍼스마켓",
    scope: "campus-market.kr",
    set: "university",
    eml: studentEml,
    tamper: (e) => e.replace("gildong@test.ac.kr", "imposter@test.ac.kr"),
    caption: "남의 메일을 받아 주소만 바꿔치기하면?",
    sub: "DKIM 서명이 깨져서 증명 자체를 만들 수 없습니다",
  },
};

const sets: Partial<Record<string, RegistrySet>> = {};
const db = new Map<string, string>(); // nullifier -> organization label, per scope
let current: Scenario = SCENARIOS.student;

function header(eml: string, name: string) {
  return new RegExp(`^${name}: (.*)$`, "mi").exec(eml)?.[1] ?? "";
}

function render(s: Scenario) {
  current = s;
  const eml = s.tamper ? s.tamper(s.eml) : s.eml;
  $("caption").innerHTML = `${s.caption}<small>${s.sub}</small>`;
  $("service-name").textContent = s.service;
  $("mail-from").textContent = header(eml, "From");
  $("mail-subject").textContent = header(eml, "Subject");
  $("mail-dkim").textContent = header(eml, "DKIM-Signature").slice(0, 60) + "…";
  $("mail").classList.toggle("tampered", !!s.tamper);
  $("packet").innerHTML = `<div class="packet-empty">증명을 생성하면<br />여기에 표시됩니다</div>`;
  $("packet").classList.remove("sending");
  $("result").innerHTML = `<div class="result-empty">증명 대기 중…</div>`;
  $("btn-again").hidden = true;
  resetSteps();
  renderDb();
}

function resetSteps() {
  document.querySelectorAll<HTMLLIElement>("#steps li").forEach((li) => (li.className = ""));
  $("timer").textContent = "";
}

function step(name: string) {
  const items = [...document.querySelectorAll<HTMLLIElement>("#steps li")];
  const idx = items.findIndex((li) => li.dataset.step === name);
  items.forEach((li, i) => (li.className = i < idx ? "done" : i === idx ? "active" : ""));
}

function renderDb(highlight?: string) {
  const rows = [...db.entries()]
    .filter(([k]) => k.startsWith(current.scope + ":"))
    .map(([k, org]) => {
      const n = k.split(":")[1];
      return `<tr class="${n === highlight ? "new" : ""}"><td>${n.slice(0, 10)}…${n.slice(-4)}</td><td>${org}</td><td class="none">저장 안 함</td></tr>`;
    });
  $("db").querySelector("tbody")!.innerHTML = rows.join("") || `<tr><td colspan="3" style="color:var(--muted);font-family:inherit">아직 회원이 없습니다</td></tr>`;
}

function showPacket(p: ZeroProof, reveal: boolean) {
  const out = decodePublicInputs(p.publicInputs);
  const bytes = Math.round((p.proof.length * 3) / 4);
  $("packet").classList.add("sending");
  $("packet").innerHTML = `
    <div class="kv"><span>registry</span><b>${current.set === "university" ? "한국 대학" : "한국 기업"} 집합 루트<br/>${out.registryRoot.slice(0, 14)}…</b></div>
    <div class="kv ${reveal ? "" : "hidden"}"><span>소속</span><b>${reveal ? out.domain : "비공개 (집합 소속만 증명)"}</b></div>
    <div class="kv"><span>최근성</span><b>${out.minTimestamp ? new Date(out.minTimestamp * 1000).toLocaleDateString("ko-KR") + " 이후 발송" : "증명 안 함"}</b></div>
    <div class="kv"><span>nullifier</span><b>${out.nullifier.slice(0, 18)}…</b></div>
    <div class="kv no"><span>이메일 주소</span><b>포함 안 됨 ✓</b></div>
    <div class="kv no"><span>이름</span><b>포함 안 됨 ✓</b></div>
    <div class="kv no"><span>메일 내용</span><b>포함 안 됨 ✓</b></div>
    <div class="size">증명 크기 ${(bytes / 1024).toFixed(1)}KB</div>`;
}

function verdict(kind: "ok" | "bad" | "dup", title: string, body: string, meta = "") {
  $("result").innerHTML = `<div class="verdict ${kind}"><h3>${title}</h3><p>${body}</p>${meta ? `<div class="meta">${meta}</div>` : ""}</div>`;
}

async function run(eml: string, isRetry = false) {
  const btn = $<HTMLButtonElement>("btn-prove");
  btn.disabled = true;
  $<HTMLButtonElement>("btn-again").hidden = true;
  resetSteps();
  $("result").innerHTML = `<div class="result-empty">증명 대기 중…</div>`;
  $("packet").classList.remove("sending");
  $("packet").innerHTML = `<div class="packet-empty">증명 생성 중…</div>`;
  const reveal = $<HTMLInputElement>("opt-reveal").checked;
  const fresh = $<HTMLInputElement>("opt-fresh").checked;
  const now = Math.floor(Date.parse("2026-12-23T12:00:00+09:00") / 1000);
  const set = (sets[current.set] ??= await buildSet(registry, current.set));

  let ticker: number | undefined;
  try {
    const started = performance.now();
    const proof = await prove(eml, {
      scope: current.scope,
      set,
      revealDomain: reveal,
      minTimestamp: fresh ? now - 30 * 86400 : 0,
      threads,
      onStep: (s) => {
        step(s);
        if (s === "proof") {
          const t0 = performance.now();
          ticker = window.setInterval(() => ($("timer").textContent = `${((performance.now() - t0) / 1000).toFixed(1)}s`), 100);
        }
      },
    });
    clearInterval(ticker);
    document.querySelectorAll<HTMLLIElement>("#steps li").forEach((li) => (li.className = "done"));
    $("timer").textContent = `${((performance.now() - started) / 1000).toFixed(1)}s`;
    showPacket(proof, reveal);

    const t0 = performance.now();
    const r = await verify(proof, { scope: current.scope, accept: [set], registry, maxAgeDays: fresh ? 30 : undefined, now });
    const ms = (performance.now() - t0).toFixed(0);
    if (!r.valid) return verdict("bad", "❌ 거부", r.reason ?? "");

    const label = r.organization ?? (r.category === "university" ? "한국 대학 (비공개)" : "한국 기업 (비공개)");
    const key = `${current.scope}:${r.nullifier}`;
    if (db.has(key)) {
      verdict("dup", "⚠️ 이미 가입된 사용자", "같은 사람의 증명입니다. 대소문자를 바꾸거나 다른 메일을 써도 nullifier가 같아서 중복 가입이 차단됩니다.", `검증 ${ms}ms · nullifier 일치`);
      renderDb(r.nullifier);
      return;
    }
    db.set(key, label);
    renderDb(r.nullifier);
    verdict(
      "ok",
      `✅ ${r.category === "university" ? "대학생" : "재직자"} 인증 완료`,
      `${label}${fresh ? " · 최근 30일 내 활성 계정" : ""}`,
      `검증 ${ms}ms · 저장되는 개인정보 0바이트`,
    );
    if (current.again && !isRetry) $("btn-again").hidden = false;
  } catch (e) {
    clearInterval(ticker);
    const active = document.querySelector<HTMLLIElement>("#steps li.active") ?? document.querySelector<HTMLLIElement>("#steps li");
    active?.classList.replace("active", "fail") || active?.classList.add("fail");
    const msg = (e as Error).message;
    verdict(
      "bad",
      "❌ 증명 생성 불가",
      /DKIM/.test(msg) ? "메일 내용이 서명 이후 변경되었습니다. 위조된 메일로는 증명을 만들 수 없습니다." : msg,
      msg.slice(0, 80),
    );
    $("packet").innerHTML = `<div class="packet-empty">전송할 증명이 없습니다</div>`;
  } finally {
    btn.disabled = false;
  }
}

$("tabs").addEventListener("click", (e) => {
  const b = (e.target as HTMLElement).closest("button");
  if (!b) return;
  document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("active", x === b));
  render(SCENARIOS[b.dataset.scenario!]);
});
$("btn-prove").addEventListener("click", () => run(current.tamper ? current.tamper(current.eml) : current.eml));
$("btn-again").addEventListener("click", () => {
  $("mail-from").textContent = header(current.again!, "From");
  $("mail-subject").textContent = header(current.again!, "Subject");
  run(current.again!, true);
});

render(current);
// warm the prover while the user looks at the page / picks a file
preload({ threads }).catch(() => {});
(window as any).zeroReady = true;
