/**
 * ZERO 체크인, participant side: check eligibility and one-account-per-person for a DAKER contest
 * without handing over any personal data. The "server" here is simulated in the page (the proof
 * verification itself is real).
 */
import {
  prove, verify, inspectEmail, buildSet, decodePublicInputs, preload,
  type EmailInspection, type Registry, type RegistrySet,
} from "../../sdk/src/index.js";
import orgs from "../../registry/orgs.json";
import fixtureRegistry from "../../fixtures/test-registry.json";
import dns from "../../fixtures/test-dns.json";
import sampleA from "../../fixtures/student.eml?raw";
import sampleB from "../../fixtures/student-upper.eml?raw";

const SCOPE = "daker:campus-data-challenge-2027";
const MAX_AGE_DAYS = 90;
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const threads = Math.min(navigator.hardwareConcurrency || 4, 8);

// the fictional demo university answers DNS lookups from the fixture records
const realFetch = window.fetch.bind(window);
window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, location.href);
  const name = url.searchParams.get("name");
  if (name && name in dns) return new Response(JSON.stringify({ Status: 0, Answer: [{ name, type: 16, data: (dns as Record<string, string>)[name] }] }));
  return realFetch(input, init);
};

// the simulated DAKER server's table for this contest: nullifier -> account
const KEY = "zero-checkin-demo";
const loadTable = (): Record<string, string> => { try { return JSON.parse(localStorage.getItem(KEY) ?? "{}"); } catch { return {}; } };
const saveTable = (t: Record<string, string>) => { try { localStorage.setItem(KEY, JSON.stringify(t)); } catch {} };
saveTable({}); // every visit starts a fresh demo

preload({ threads }).catch(() => {});
const sets = new Map<string, RegistrySet>();
async function universities(demo: boolean) {
  const k = demo ? "demo" : "real";
  if (!sets.has(k)) sets.set(k, await buildSet((demo ? fixtureRegistry : orgs) as Registry, "university"));
  return sets.get(k)!;
}

// the participant-facing helper: turns a technical problem into what to do next
function explain(p: string) {
  if (/not in the registry|registered/.test(p)) return "이 학교의 메일 서명 키가 아직 등록되지 않았어요. 운영진에게 예외 확인을 요청할 수 있어요.";
  if (/too long/.test(p)) return "메일 머리글이 너무 길어요. 학교 메일로 나에게 짧은 제목의 새 메일을 보내고 그 메일로 다시 해 주세요.";
  if (/No DKIM signature/.test(p)) return "학교 메일 서버의 서명이 없는 메일이에요. 다른 사람에게서 받은 메일이 아니라, 내가 학교 계정으로 보낸 메일을 써 주세요.";
  if (/DKIM verification failed/.test(p)) return "서명이 맞지 않아요. 전달(포워딩)된 메일이거나 내용이 바뀐 메일일 수 있어요. 원본 메일을 다시 받아 주세요.";
  if (/no DKIM timestamp/.test(p)) return "학교 메일 서버가 발송 시각을 서명에 넣지 않아서 '최근 90일 메일'인지 증명할 수 없어요. 운영진 예외 확인을 요청해 주세요.";
  if (/too old/.test(p)) return "90일보다 오래된 메일이에요. 학교 메일로 새 메일을 하나 보내고 그 메일로 다시 해 주세요.";
  return p;
}

const fact = (label: string, value: string, cls = "") => `<div class="fact ${cls}"><span>${label}</span><b>${value}</b></div>`;
function step(name: string) {
  const items = [...document.querySelectorAll<HTMLLIElement>("#steps li")];
  const idx = items.findIndex((li) => li.dataset.step === name);
  items.forEach((li, i) => (li.className = i < idx ? "done" : i === idx ? "active" : ""));
}

async function checkIn(raw: string | Uint8Array, demo: boolean) {
  const account = $<HTMLSelectElement>("account").value;
  $("step-work").hidden = false;
  $("step-done").hidden = true;
  $("problems").innerHTML = "";
  document.querySelectorAll<HTMLLIElement>("#steps li").forEach((li) => (li.className = ""));
  $("facts").innerHTML = fact("상태", "메일 서명 확인 중…");
  const registry = (demo ? fixtureRegistry : orgs) as Registry;

  let info: EmailInspection;
  try {
    info = await inspectEmail(raw, { registry });
  } catch (e) {
    $("problems").innerHTML = `<ul><li>${esc(explain((e as Error).message))}</li></ul>`;
    return;
  }
  $("facts").innerHTML = [
    fact("학교 도메인", esc(info.domain)),
    fact("레지스트리", info.matches.length ? esc(info.matches[0].organization) : "미등록", info.matches.length ? "ok" : "warn"),
    fact("발송 시각", info.signedAt ? new Date(info.signedAt * 1000).toLocaleDateString("ko-KR") : "없음", info.signedAt ? "" : "warn"),
  ].join("");
  const problems = [...info.problems];
  if (!info.matches.some((m) => m.category === "university")) problems.push("not in the registry");
  if (!info.signedAt) problems.push("no DKIM timestamp");
  if (problems.length) {
    $("problems").innerHTML = `<b>안내 도우미</b><ul>${problems.map((p) => `<li>${esc(explain(p))}</li>`).join("")}</ul>`;
    return;
  }

  const t0 = performance.now();
  let ticker = 0;
  try {
    const set = await universities(demo);
    const now = Math.floor(Date.now() / 1000);
    const proof = await prove(raw, {
      scope: SCOPE, set, inspection: info, threads, revealDomain: $<HTMLInputElement>("opt-reveal").checked,
      minTimestamp: now - MAX_AGE_DAYS * 86400,
      onStep: (s) => {
        step(s);
        if (s === "proof") ticker = window.setInterval(() => ($("timer").textContent = `${((performance.now() - t0) / 1000).toFixed(1)}s`), 100);
      },
    });
    clearInterval(ticker);
    document.querySelectorAll<HTMLLIElement>("#steps li").forEach((li) => (li.className = "done"));
    const took = ((performance.now() - t0) / 1000).toFixed(1);

    // ---- simulated DAKER server: verify, then check one-account-per-person
    const v0 = performance.now();
    const r = await verify(proof, { scope: SCOPE, accept: [set], maxAgeDays: MAX_AGE_DAYS, registry, now });
    const vms = (performance.now() - v0).toFixed(0);
    $("step-done").hidden = false;
    if (!r.valid) {
      $("result").innerHTML = `<div class="verdict bad"><h3>확인 실패</h3><p>${esc(r.reason ?? "")}</p></div>`;
      return;
    }
    const table = loadTable();
    const owner = table[r.nullifier!];
    const label = r.organization ?? "국내 대학 (학교 이름 비공개)";
    if (owner && owner !== account) {
      $("result").innerHTML = `<div class="verdict dup"><h3>⚠️ 이미 다른 계정으로 참가 중인 사람이에요</h3>
        <p>이 사람은 <b>${owner === "acct-A" ? "계정 A" : "계정 B"}</b>로 이미 체크인했어요. 같은 학교 메일 계정이면 다른 날 보낸 메일이든, 주소의 대소문자를 바꿨든 같은 식별값이 나와요. 운영진은 누구인지 몰라도 "같은 사람"이라는 것만은 확실히 알 수 있어요.</p>
        <div class="meta">대회 식별값 ${r.nullifier!.slice(0, 18)}… · 검증 ${vms}ms</div></div>`;
      $("dupdemo").hidden = true;
      $("stored").textContent = "새로 저장한 것 없음: 이미 등록된 대회 식별값이라 이 계정의 참가를 막았어요.";
      return;
    } else {
      table[r.nullifier!] = account;
      saveTable(table);
      $("result").innerHTML = `<div class="verdict ok"><h3>✅ 참가 자격 확인됨</h3><p>${esc(label)} · 최근 ${MAX_AGE_DAYS}일 안에 쓴 학교 메일 계정</p>
        <div class="meta">증명 ${took}s · 검증 ${vms}ms · 저장한 개인정보 0개</div></div>`;
      $("dupdemo").hidden = !demo || account !== "acct-A";
    }
    const out = decodePublicInputs(proof.publicInputs);
    $("stored").textContent = JSON.stringify(
      { 대회: SCOPE, 계정: account, 대회_식별값: r.nullifier, 소속: out.revealDomain ? out.domain : "국내 대학(비공개)", 최근성: `${new Date(out.minTimestamp * 1000).toLocaleDateString("ko-KR")} 이후 발송`, 이메일: "없음", 이름: "없음" },
      null, 2,
    );
  } catch (e) {
    clearInterval(ticker);
    $("problems").innerHTML = `<b>안내 도우미</b><ul><li>${esc(explain((e as Error).message))}</li></ul>`;
  }
}

$("btn-sample-a").addEventListener("click", () => { $<HTMLSelectElement>("account").value = "acct-A"; checkIn(sampleA, true); });
$("btn-sample-b").addEventListener("click", () => { $<HTMLSelectElement>("account").value = "acct-B"; checkIn(sampleB, true); });
$<HTMLInputElement>("file").addEventListener("change", async (e) => {
  const f = (e.target as HTMLInputElement).files?.[0];
  if (f) checkIn(new Uint8Array(await f.arrayBuffer()), false);
});
(window as any).zeroReady = true;
