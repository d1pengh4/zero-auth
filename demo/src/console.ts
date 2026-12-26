/**
 * ZERO 체크인, operator side: the eligibility policy assistant and duplicate-account detection.
 * Suggestions come from checkin-ai.ts; the operator decides; ZERO proofs settle "same person or not"
 * (the proofs here are real and verified in the page).
 */
import { verify, buildSet, type Registry, type ZeroProof } from "../../sdk/src/index.js";
import { detectDuplicates, draftPolicy, SAMPLE_DRAFTS, type Account, type Policy } from "./checkin-ai";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const SET_NAME: Record<Policy["set"], string> = { university: "국내 대학", company: "기업", public: "공공기관", hospital: "병원" };

const log: string[] = [];
function record(line: string) {
  log.push(`${new Date().toLocaleTimeString("ko-KR")}  ${line}`);
  $("log").textContent = log.join("\n");
}

// ---------------------------------------------------------------- ② policy assistant
const samples = Object.keys(SAMPLE_DRAFTS);
$("samples").innerHTML = samples.map((s, i) => `<option value="${i}">예시 ${i + 1}: ${esc(s)}</option>`).join("") + `<option value="free">직접 입력</option>`;
$<HTMLTextAreaElement>("rule").value = samples[0];
$("samples").addEventListener("change", () => {
  const v = $<HTMLSelectElement>("samples").value;
  $<HTMLTextAreaElement>("rule").value = v === "free" ? "" : samples[+v];
  $("policy").innerHTML = "";
});

let draft: Policy | undefined;
function renderPolicy(p: Policy, approved = false) {
  $("policy").innerHTML = `<div class="policy">
    <div><span class="aitag">${approved ? "운영자 승인됨" : p.source}</span>${approved ? "이 설정이 대회에 적용됐어요." : "아직 적용되지 않았어요. 확인하고 승인해 주세요."}</div>
    <div><span class="k">받는 기관 집합</span><select id="p-set" ${approved ? "disabled" : ""}>${Object.entries(SET_NAME).map(([k, v]) => `<option value="${k}" ${k === p.set ? "selected" : ""}>${v}</option>`).join("")}</select></div>
    <div><span class="k">기관명 공개</span><label><input type="checkbox" id="p-reveal" ${p.revealDomain ? "checked" : ""} ${approved ? "disabled" : ""}/> 필요</label></div>
    <div><span class="k">최근 메일 조건</span><input type="number" id="p-age" min="0" max="365" value="${p.maxAgeDays ?? 0}" ${approved ? "disabled" : ""} style="width:70px"/> 일 이내 (0 = 조건 없음)</div>
    <div><span class="k">1인 1계정</span><label><input type="checkbox" id="p-one" ${p.onePerPerson ? "checked" : ""} ${approved ? "disabled" : ""}/> 확인</label></div>
    ${p.unverifiable.length ? `<div class="warn"><b>메일 증명으로 확인할 수 없는 조건 (운영자 판단 필요)</b><ul>${p.unverifiable.map((u) => `<li>${esc(u)}</li>`).join("")}</ul></div>` : ""}
    <div><span class="k">참가자 안내문</span><textarea id="p-notice" ${approved ? "disabled" : ""}>${esc(p.notice)}</textarea></div>
    ${approved ? "" : `<div><button class="primary" id="btn-approve">승인하고 적용</button></div>`}
  </div>`;
  $("btn-approve")?.addEventListener("click", () => {
    const final: Policy = {
      ...p,
      set: $<HTMLSelectElement>("p-set").value as Policy["set"],
      revealDomain: $<HTMLInputElement>("p-reveal").checked,
      maxAgeDays: +$<HTMLInputElement>("p-age").value || undefined,
      onePerPerson: $<HTMLInputElement>("p-one").checked,
      notice: $<HTMLTextAreaElement>("p-notice").value,
    };
    const changed = (["set", "revealDomain", "maxAgeDays", "onePerPerson", "notice"] as const).filter((k) => final[k] !== p[k]);
    record(`[정책] ${p.source} → 운영자 승인${changed.length ? ` (운영자가 수정: ${changed.join(", ")})` : " (수정 없음)"}`);
    renderPolicy(final, true);
  });
}
$("btn-draft").addEventListener("click", () => {
  const text = $<HTMLTextAreaElement>("rule").value.trim();
  if (!text) return;
  draft = draftPolicy(text);
  record(`[정책] 초안 생성 (${draft.source}): "${text.slice(0, 40)}${text.length > 40 ? "…" : ""}"`);
  renderPolicy(draft);
});

// ---------------------------------------------------------------- ③ duplicate detection
const [{ accounts }, proofs, registry, answer] = await Promise.all([
  fetch("/checkin/submissions.json").then((r) => r.json()) as Promise<{ accounts: Account[] }>,
  fetch("/checkin/proofs.json").then((r) => r.json()) as Promise<{ scope: string; byAccount: Record<string, ZeroProof> }>,
  fetch("/checkin/registry.json").then((r) => r.json()) as Promise<Registry>,
  fetch("/checkin/answer-key.json").then((r) => r.json()) as Promise<{ dupPairs: [string, string][] }>,
]);

const t0 = performance.now();
const top = detectDuplicates(accounts, 15);
const ms = (performance.now() - t0).toFixed(0);
const key = new Set(answer.dupPairs.map((p) => [...p].sort().join("|")));
const hits = top.filter((s) => key.has([s.a, s.b].sort().join("|"))).length;
$("metric").innerHTML = `<span>계정 <b>${accounts.length}</b>개 · 비교한 쌍 <b>${(accounts.length * (accounts.length - 1)) / 2}</b>개 · ${ms}ms</span>
  <span>평가: 정답(일부러 섞은 중복 ${key.size}쌍) 중 상위 15개 안에 <b>${hits}/${key.size}</b></span>`;

let setPromise: ReturnType<typeof buildSet> | undefined;
async function checkPair(a: string, b: string, el: HTMLElement) {
  const out = el.querySelector<HTMLElement>(".outcome")!;
  const pa = proofs.byAccount[a];
  const pb = proofs.byAccount[b];
  record(`[중복] 운영자가 ${a}·${b}에 ZERO 체크인 확인 요청`);
  if (!pa || !pb) {
    out.className = "outcome";
    out.textContent = "요청 보냄. 두 계정이 체크인하면 결과가 여기 표시돼요. (이 시연에서는 u023·u091, u026·u091 쌍만 증명이 준비돼 있어요)";
    return;
  }
  out.className = "outcome";
  out.textContent = "두 계정의 증명 검증 중…";
  setPromise ??= buildSet(registry, "university");
  const set = await setPromise;
  const opts = { scope: proofs.scope, accept: [set], registry, maxAgeDays: 90 };
  const v0 = performance.now();
  const [ra, rb] = await Promise.all([verify(pa, opts), verify(pb, opts)]);
  const vms = (performance.now() - v0).toFixed(0);
  if (!ra.valid || !rb.valid) {
    out.className = "outcome same";
    out.textContent = `증명이 유효하지 않아요: ${ra.reason ?? rb.reason}`;
    return;
  }
  const same = ra.nullifier === rb.nullifier;
  out.className = `outcome ${same ? "same" : "diff"}`;
  out.innerHTML = same
    ? `두 계정의 대회 식별값이 같아요 → <b>같은 사람</b>. 대회 규칙에 따라 처리할 수 있어요.<br/><span class="muted">${ra.nullifier!.slice(0, 22)}… · 검증 ${vms}ms · 받은 개인정보 0건</span>`
    : `두 계정의 대회 식별값이 달라요 → <b>다른 사람</b>. 의심을 풀어요.<br/><span class="muted">${ra.nullifier!.slice(0, 12)}… ≠ ${rb.nullifier!.slice(0, 12)}… · 검증 ${vms}ms · 받은 개인정보 0건</span>`;
  record(`[중복] 증명 결과 ${a}·${b}: ${same ? "같은 사람 (식별값 일치)" : "다른 사람 (식별값 불일치) → 의심 해제"}`);
}

// put the two pairs that have demo proofs where a viewer will find them, keep the rest in rank order
const ranked = top.map((s, i) => ({ ...s, rank: i + 1 }));
const hasProofs = (s: { a: string; b: string }) => !!(proofs.byAccount[s.a] && proofs.byAccount[s.b]);
$("suspects").innerHTML = ranked
  .map((s) => `<div class="suspect" data-a="${s.a}" data-b="${s.b}">
    <div class="shead"><span class="muted">#${s.rank}</span><b>${s.a} · ${s.b}</b><span class="score">${s.score.toFixed(2)}</span><span class="aitag">AI 제안</span>${hasProofs(s) ? `<span class="aitag">시연 증명 있음</span>` : ""}</div>
    <ul>${s.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
    <div class="actions"><button class="primary act-check">체크인 확인 요청</button><button class="secondary act-dismiss">무시</button></div>
    <div class="outcome"></div>
  </div>`)
  .join("");
$("suspects").addEventListener("click", (e) => {
  const btn = (e.target as HTMLElement).closest("button");
  const card = btn?.closest<HTMLElement>(".suspect");
  if (!btn || !card) return;
  const { a, b } = card.dataset as { a: string; b: string };
  if (btn.classList.contains("act-check")) checkPair(a, b, card);
  else {
    card.querySelector<HTMLElement>(".outcome")!.textContent = "운영자가 무시함";
    record(`[중복] 운영자가 ${a}·${b} 제안을 무시`);
  }
});
(window as any).zeroReady = true;
