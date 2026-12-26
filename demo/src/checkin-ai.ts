/**
 * ZERO 체크인: the operator-side assistants.
 *  - detectDuplicates: scores every account pair for "same person running two accounts"
 *  - draftPolicy: turns an eligibility sentence into a verification policy draft
 * Both only *suggest*. An operator approves, and a ZERO proof settles the facts.
 */
export type Sub = { t: number; score: number };
export type Account = { id: string; nick: string; subs: Sub[] };

export interface Suspicion {
  a: string;
  b: string;
  score: number; // 0..1
  reasons: string[];
  stats: { follow: number; medianLagMin: number; scoreGap: number };
}

const median = (xs: number[]) => {
  const s = [...xs].sort((x, y) => x - y);
  return s.length ? s[Math.floor(s.length / 2)] : 0;
};

/**
 * Two signals that a second account shadows a first one:
 *  1. follow rate: share of A's submissions followed by one of B's within 15 minutes
 *  2. score gap: how close the scores are on those follow-ups
 * A consistent lag (always "a few minutes later") makes it stronger.
 */
function pairScore(x: Account, y: Account): Suspicion | undefined {
  const lead = x.subs.length <= y.subs.length ? x : y;
  const other = lead === x ? y : x;
  if (lead.subs.length < 4) return;
  const lags: number[] = [];
  const gaps: number[] = [];
  for (const s of lead.subs) {
    let best: Sub | undefined;
    for (const o of other.subs) {
      const d = Math.abs(o.t - s.t);
      if (d <= 15 * 60_000 && (!best || d < Math.abs(best.t - s.t))) best = o;
    }
    if (best) {
      lags.push(Math.abs(best.t - s.t) / 60_000);
      gaps.push(Math.abs(best.score - s.score));
    }
  }
  const follow = lags.length / lead.subs.length;
  if (follow < 0.3) return;
  const scoreGap = median(gaps);
  const lagMed = median(lags);
  const lagSpread = median(lags.map((l) => Math.abs(l - lagMed)));
  const closeness = Math.max(0, 1 - scoreGap / 0.01);
  const steadiness = Math.max(0, 1 - lagSpread / 5);
  const score = +(0.5 * follow + 0.35 * closeness + 0.15 * steadiness).toFixed(2);
  const reasons = [
    `${lead.id}의 제출 ${lead.subs.length}회 중 ${lags.length}회 직후(중앙값 ${lagMed.toFixed(0)}분 뒤)에 ${other.id}의 제출이 있음`,
    `그때 두 계정의 점수 차이 중앙값 ${scoreGap.toFixed(4)}`,
  ];
  if (steadiness > 0.6) reasons.push("제출 간격이 일정함 (한 사람이 번갈아 제출하는 패턴과 비슷)");
  return { a: lead.id, b: other.id, score, reasons, stats: { follow, medianLagMin: lagMed, scoreGap } };
}

export function detectDuplicates(accounts: Account[], top = 15): Suspicion[] {
  const out: Suspicion[] = [];
  for (let i = 0; i < accounts.length; i++) {
    for (let j = i + 1; j < accounts.length; j++) {
      const s = pairScore(accounts[i], accounts[j]);
      if (s) out.push(s);
    }
  }
  return out.sort((p, q) => q.score - p.score).slice(0, top);
}

// ---------------------------------------------------------------- eligibility policy

export interface Policy {
  set: "university" | "company" | "public" | "hospital";
  revealDomain: boolean;
  maxAgeDays?: number;
  onePerPerson: boolean;
  unverifiable: string[]; // conditions a mail proof cannot check: operator decides
  notice: string; // shown to participants
  source: "AI 초안 (사전 생성)" | "규칙 기반 초안";
}

/**
 * Example drafts written by an LLM ahead of time (no API key is needed to try the prototype).
 * The keys are the sample eligibility texts offered in the console.
 */
export const SAMPLE_DRAFTS: Record<string, Policy> = {
  "국내 4년제 대학(원) 재학생 및 휴학생. 졸업생 제외. 1인 1계정만 참가 가능.": {
    set: "university", revealDomain: false, maxAgeDays: 90, onePerPerson: true,
    unverifiable: ["4년제 여부: 레지스트리는 학교 단위로 묶여 있어 학제를 구분하지 않음", "휴학생: 메일 계정이 유지되면 통과, 별도 확인 불가"],
    notice: "이 대회는 국내 대학(원) 재학·휴학생만 참가할 수 있어요. 학교 메일로 최근 90일 안에 보낸 메일 한 통이면 확인돼요. 이름·학번·이메일 주소는 받지 않아요.",
    source: "AI 초안 (사전 생성)",
  },
  "OO대학교 재학생만 참가 가능합니다. 팀당 최대 4인.": {
    set: "university", revealDomain: true, maxAgeDays: 120, onePerPerson: true,
    unverifiable: ["특정 학교 한정: 기관명 공개를 요구하고, 결과의 도메인이 OO대학교인지 운영자가 확인", "팀 구성 인원: 체크인과 별개로 팀 기능에서 관리"],
    notice: "OO대학교 재학생만 참가할 수 있어요. 체크인할 때 학교 이름이 운영진에게 공개돼요. 이메일 주소와 이름은 공개되지 않아요.",
    source: "AI 초안 (사전 생성)",
  },
  "현직 의료기관 종사자 대상. 개인 참가.": {
    set: "hospital", revealDomain: false, maxAgeDays: 30, onePerPerson: true,
    unverifiable: ["직종(의사·간호사 등): 메일로는 기관 소속만 확인 가능", "레지스트리의 병원은 4곳뿐이라 다른 병원 종사자는 운영진 예외 확인 필요"],
    notice: "병원 메일로 최근 30일 안에 보낸 메일 한 통으로 소속을 확인해요. 어느 병원인지는 공개하지 않아도 돼요.",
    source: "AI 초안 (사전 생성)",
  },
};

/** Fallback for free text: keyword rules, clearly labeled as such. */
export function draftPolicy(text: string): Policy {
  const sample = SAMPLE_DRAFTS[text.trim()];
  if (sample) return sample;
  const t = text.replace(/\s+/g, " ");
  const set: Policy["set"] = /병원|의료/.test(t) ? "hospital" : /공무원|공공기관|공단/.test(t) ? "public" : /재직|직장인|회사|기업/.test(t) ? "company" : "university";
  const specific = /([가-힣A-Za-z]+(대학교|대학|대))\s*(재학생|학생)만/.exec(t);
  const unverifiable: string[] = [];
  if (/4년제|전문대/.test(t)) unverifiable.push("학제(4년제·전문대) 구분은 메일로 확인할 수 없음");
  if (/휴학/.test(t)) unverifiable.push("휴학생 여부는 확인할 수 없음 (메일 계정이 유지되면 통과)");
  if (/학년|전공|학과/.test(t)) unverifiable.push("학년·전공은 메일로 확인할 수 없음");
  if (/나이|만\s*\d+세|청소년/.test(t)) unverifiable.push("나이는 메일로 확인할 수 없음");
  if (specific) unverifiable.push(`특정 기관(${specific[1]}) 한정: 기관명 공개를 요구하고 운영자가 확인`);
  const excludeAlumni = /졸업생\s*(제외|불가)|재학/.test(t);
  return {
    set,
    revealDomain: !!specific,
    maxAgeDays: excludeAlumni ? 90 : undefined,
    onePerPerson: /1인|중복|한 계정|개인/.test(t) || true,
    unverifiable,
    notice: `${{ university: "대학", company: "기업", public: "공공기관", hospital: "병원" }[set]} 메일 한 통으로 참가 자격을 확인해요. 이메일 주소와 이름은 받지 않아요.`,
    source: "규칙 기반 초안",
  };
}
