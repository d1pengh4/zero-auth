import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Noir } from "@noir-lang/noir_js";
import c2048 from "../circuit/zero_email_2048.json" with { type: "json" };
import {
  prove, verify, destroy, buildSet, prepareEmailInputs, scopeToField, newDeviceSecret,
  type Registry, type RegistrySet, type Resolver, type ZeroProof,
} from "../src/index.js";

const fx = (f: string) => readFileSync(new URL(`../../fixtures/${f}`, import.meta.url), "utf8");
const dns: Record<string, string> = JSON.parse(fx("test-dns.json"));
const resolver: Resolver = async (name) => {
  if (!dns[name]) throw Object.assign(new Error(`ENOTFOUND ${name}`), { code: "ENOTFOUND" });
  return [[dns[name]]];
};
const registry: Registry = JSON.parse(fx("test-registry.json"));
const NOW = Math.floor(Date.parse("2026-12-23T10:00:00+09:00") / 1000);
const SCOPE = "campus-market.kr";

let universities: RegistrySet;
let companies: RegistrySet;
let proof: ZeroProof;
const nullifierOf = async (p: ZeroProof, accept = [universities]) =>
  (await verify(p, { scope: SCOPE, accept, now: NOW })).nullifier;

before(async () => {
  universities = await buildSet(registry, "university");
  companies = await buildSet(registry, "company");
});
after(destroy);

test("university member, domain disclosed: no address leaves the device", async () => {
  proof = await prove(fx("student.eml"), { scope: SCOPE, set: universities, resolver });
  assert.ok(!JSON.stringify(proof).includes("gildong"), "proof must not contain the email address");

  const r = await verify(proof, { scope: SCOPE, accept: [universities], registry, now: NOW });
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.category, "university");
  assert.equal(r.domain, "test.ac.kr");
  assert.equal(r.organization, "테스트대학교");
  assert.equal(r.keyBits, 2048);
  assert.match(r.nullifier!, /^0x[0-9a-f]{64}$/);
});

test("same person, different email and casing -> same nullifier (no duplicate accounts)", async () => {
  const p = await prove(fx("student-upper.eml"), { scope: SCOPE, set: universities, resolver });
  assert.equal(await nullifierOf(p), await nullifierOf(proof));
});

test("different person -> different nullifier", async () => {
  const p = await prove(fx("other-student.eml"), { scope: SCOPE, set: universities, resolver });
  const n = await nullifierOf(p);
  assert.ok(n);
  assert.notEqual(n, await nullifierOf(proof));
});

test("different service -> unlinkable nullifier; proofs cannot be replayed across services", async () => {
  const other = await prove(fx("student.eml"), { scope: "another-service.kr", set: universities, resolver });
  const r = await verify(other, { scope: "another-service.kr", accept: [universities] });
  assert.equal(r.valid, true, r.reason);
  assert.notEqual(r.nullifier, await nullifierOf(proof));

  const replay = await verify(proof, { scope: "another-service.kr", accept: [universities] });
  assert.equal(replay.valid, false);
  assert.match(replay.reason!, /scope/);
});

test("hidden organization: proves only 'member of a Korean university'", async () => {
  const anon = await prove(fx("student.eml"), { scope: SCOPE, set: universities, revealDomain: false, resolver });
  assert.ok(!JSON.stringify(anon.publicInputs).includes(Buffer.from("test").toString("hex")));

  const r = await verify(anon, { scope: SCOPE, accept: [universities], registry });
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.category, "university");
  assert.equal(r.domain, undefined);
  assert.equal(r.organization, undefined);
  // still one account per person, whether or not the organization is disclosed
  assert.equal(r.nullifier, await nullifierOf(proof));

  const strict = await verify(anon, { scope: SCOPE, accept: [universities], requireDomain: true });
  assert.equal(strict.valid, false);
});

test("beyond universities: company employee proves membership of the company set", async () => {
  const p = await prove(fx("employee.eml"), { scope: SCOPE, set: companies, resolver });
  const r = await verify(p, { scope: SCOPE, accept: [companies], registry });
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.category, "company");
  assert.equal(r.organization, "테스트전자");

  // a university-only service rejects it, and a multi-set service tells which set matched
  assert.equal((await verify(p, { scope: SCOPE, accept: [universities] })).valid, false);
  assert.equal((await verify(p, { scope: SCOPE, accept: [universities, companies] })).category, "company");

  // a company key cannot be passed off as a university member
  await assert.rejects(prove(fx("employee.eml"), { scope: SCOPE, set: universities, resolver }), /not in the "university" registry/);
});

test("freshness: proves the account sent mail recently (filters stale / alumni accounts)", async () => {
  const minTimestamp = NOW - 30 * 86400;
  const fresh = await prove(fx("student.eml"), { scope: SCOPE, set: universities, minTimestamp, resolver });
  const r = await verify(fresh, { scope: SCOPE, accept: [universities], maxAgeDays: 90, now: NOW });
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.freshSince, minTimestamp);

  // a proof without a freshness claim does not satisfy a freshness policy
  const stale = await verify(proof, { scope: SCOPE, accept: [universities], maxAgeDays: 90, now: NOW });
  assert.equal(stale.valid, false);

  // a two-year-old email cannot claim to be recent: the SDK refuses, and so does the circuit
  await assert.rejects(prove(fx("student-old.eml"), { scope: SCOPE, set: universities, minTimestamp, resolver }), /too old/);
  const { inputs } = await prepareEmailInputs(fx("student-old.eml"), { scope: SCOPE, set: universities, resolver });
  inputs.min_timestamp = String(minTimestamp);
  await assert.rejects(new Noir(c2048 as any).execute(inputs as any));
});

test("1024-bit DKIM keys (most Korean universities) -> same person, same nullifier", async () => {
  const p = await prove(fx("student-1024.eml"), { scope: SCOPE, set: universities, resolver });
  assert.equal(p.keyBits, 1024);
  assert.equal(await nullifierOf(p), await nullifierOf(proof));
  assert.equal((await verify(p, { scope: SCOPE, accept: [universities], minKeyBits: 2048 })).valid, false);
  assert.equal((await verify({ ...p, keyBits: 2048 }, { scope: SCOPE, accept: [universities] })).valid, false);
});

test("rejects tampered public inputs: disclosed domain or registry root", async () => {
  const forgedDomain = structuredClone(proof);
  forgedDomain.publicInputs[6] = "0x" + "b".charCodeAt(0).toString(16).padStart(64, "0"); // test.ac.kr -> best.ac.kr
  assert.equal((await verify(forgedDomain, { scope: SCOPE, accept: [universities] })).reason, "Invalid proof");

  const forgedRoot = structuredClone(proof);
  forgedRoot.publicInputs[5] = companies.root;
  assert.equal((await verify(forgedRoot, { scope: SCOPE, accept: [companies] })).reason, "Invalid proof");
});

test("session challenge: a stolen proof cannot be replayed into another sign-up", async () => {
  const p = await prove(fx("student.eml"), { scope: SCOPE, set: universities, challenge: "session-A", resolver });
  assert.equal((await verify(p, { scope: SCOPE, accept: [universities], challenge: "session-A" })).valid, true);
  const other = await verify(p, { scope: SCOPE, accept: [universities], challenge: "session-B" });
  assert.equal(other.valid, false);
  assert.match(other.reason!, /challenge/);

  // rewriting the public challenge to the new session breaks the SNARK: the binding is real
  const forged = structuredClone(p);
  forged.publicInputs[3] = scopeToField("challenge:session-B");
  assert.equal((await verify(forged, { scope: SCOPE, accept: [universities], challenge: "session-B" })).reason, "Invalid proof");
});

test("anonymous mode: pseudonym unlinkable to the address, stable per device secret, opt-in for verifiers", async () => {
  const secret = newDeviceSecret();
  const p = await prove(fx("student.eml"), { scope: SCOPE, set: universities, revealDomain: false, anonymousSecret: secret, resolver });
  assert.equal((await verify(p, { scope: SCOPE, accept: [universities] })).valid, false, "unique-only services reject it");

  const r = await verify(p, { scope: SCOPE, accept: [universities], allowAnonymous: true });
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.mode, "anonymous");
  assert.notEqual(r.nullifier, await nullifierOf(proof), "not derivable from the address");

  // same secret, different email of the same person -> same pseudonym
  const p2 = await prove(fx("student-upper.eml"), { scope: SCOPE, set: universities, revealDomain: false, anonymousSecret: secret, resolver });
  assert.equal((await verify(p2, { scope: SCOPE, accept: [universities], allowAnonymous: true })).nullifier, r.nullifier);

  // flipping the public mode flag on a unique proof breaks the SNARK
  const forged = structuredClone(proof);
  forged.publicInputs[4] = "0x" + "1".padStart(64, "0");
  assert.equal((await verify(forged, { scope: SCOPE, accept: [universities], allowAnonymous: true })).reason, "Invalid proof");
});

test("long signed headers (reply-all, long threads) fall back to the large circuit", async () => {
  const p = await prove(fx("student-long.eml"), { scope: SCOPE, set: universities, resolver });
  assert.equal(p.large, true);
  const r = await verify(p, { scope: SCOPE, accept: [universities], registry });
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.nullifier, await nullifierOf(proof), "same person, same nullifier, whichever circuit");
  // claiming the standard circuit for a large proof fails: each circuit has its own verification key
  assert.equal((await verify({ ...p, large: undefined }, { scope: SCOPE, accept: [universities] })).reason, "Invalid proof");
});

test("simple header canonicalization (SpamSniper-style) with folded headers -> same person, same nullifier", async () => {
  const p = await prove(fx("student-simple.eml"), { scope: SCOPE, set: universities, minTimestamp: NOW - 86400, resolver });
  const r = await verify(p, { scope: SCOPE, accept: [universities], registry, maxAgeDays: 30, now: NOW });
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.organization, "테스트대학교");
  assert.equal(r.nullifier, await nullifierOf(proof));
});

test("rejects an email whose content was modified after signing", async () => {
  const tampered = fx("student.eml").replace("gildong@test.ac.kr", "imposter@test.ac.kr");
  await assert.rejects(prove(tampered, { scope: SCOPE, set: universities, resolver }), /DKIM verification failed/);
});
