/**
 * Data for the ZERO 체크인 prototype (DACON HUMAN IN THE LOOP):
 *  - submissions.json: 100 fictional accounts in a leaderboard contest, 10 of them secretly duplicate
 *    pairs (same person, offset submission times, near-identical score trajectories)
 *  - proofs.json: real ZERO check-in proofs made with the fictional test.ac.kr mails, so the operator
 *    console can verify for real which suspicious accounts are the same person
 */
import { readFileSync, writeFileSync } from "node:fs";
import { prove, buildSet, destroy, type Registry } from "../src/index.js";

const OUT = new URL("../../demo/public/checkin/", import.meta.url);
const SCOPE = "daker:campus-data-challenge-2027";
let seed = 20270104;
const rand = () => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);

type Sub = { t: number; score: number };
const START = Date.parse("2027-01-04T00:00:00+09:00");
function honest(skill: number): Sub[] {
  const subs: Sub[] = [];
  let score = 0.5 + skill * 0.2;
  const n = 6 + Math.floor(rand() * 18);
  for (let i = 0; i < n; i++) {
    score = Math.min(0.97, score + (rand() - 0.3) * 0.02);
    subs.push({ t: START + Math.floor(rand() * 14 * 86400) * 1000, score: +score.toFixed(4) });
  }
  return subs.sort((a, b) => a.t - b.t);
}
function shadow(of: Sub[]): Sub[] {
  // a second account run by the same person: shortly after each original, tiny score differences
  return of.map((s) => ({ t: s.t + (2 + Math.floor(rand() * 6)) * 60_000, score: +(s.score + (rand() - 0.5) * 0.003).toFixed(4) }));
}

const accounts: { id: string; nick: string; subs: Sub[] }[] = [];
for (let i = 1; i <= 90; i++) accounts.push({ id: `u${String(i).padStart(3, "0")}`, nick: `참가자${i}`, subs: honest(rand()) });
const dupPairs: [string, string][] = [];
for (let k = 0; k < 10; k++) {
  const orig = accounts[Math.floor(rand() * 90)];
  if (dupPairs.some(([a]) => a === orig.id)) { k--; continue; }
  const id = `u${String(91 + k).padStart(3, "0")}`;
  accounts.push({ id, nick: `참가자${91 + k}`, subs: shadow(orig.subs) });
  dupPairs.push([orig.id, id]);
}
// shuffle ids so the duplicates are not obvious by number
accounts.sort(() => rand() - 0.5);
writeFileSync(new URL("submissions.json", OUT), JSON.stringify({ scope: SCOPE, accounts }));
writeFileSync(new URL("answer-key.json", OUT), JSON.stringify({ note: "평가용 정답(중복 쌍). 화면에서는 쓰지 않음", dupPairs }, null, 2));

// real proofs for the demo: two suspicious pairs, one truly the same person, one not
const fx = (f: string) => readFileSync(new URL(`../../fixtures/${f}`, import.meta.url), "utf8");
const dns: Record<string, string> = JSON.parse(fx("test-dns.json"));
const resolver = async (n: string) => [[dns[n]]];
const registry: Registry = JSON.parse(fx("test-registry.json"));
const set = await buildSet(registry, "university");
// prove "mail sent within the last 30 days" so the console can require recent mail (valid ~60 more days)
const minTimestamp = Math.floor(Date.now() / 1000) - 30 * 86400;
const mk = (file: string) => prove(fx(file), { scope: SCOPE, set, resolver, revealDomain: false, minTimestamp });
const [a1, a2] = dupPairs[0];
const proofs = {
  scope: SCOPE,
  root: set.root,
  byAccount: {
    [a1]: await mk("student.eml"),        // the same student ...
    [a2]: await mk("student-upper.eml"),  // ... from another mail and casing
    u026: await mk("other-student.eml"),  // a different student: u026·u091 is a false positive (rank 12) the proofs clear
  },
};
writeFileSync(new URL("proofs.json", OUT), JSON.stringify(proofs));
writeFileSync(new URL("registry.json", OUT), JSON.stringify(registry));
console.log("accounts", accounts.length, "dup pairs", dupPairs.length, "proofs for", Object.keys(proofs.byAccount));
await destroy();
