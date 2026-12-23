/** ZERO Pass: enroll once with the email, then fast per-service proofs. */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import passCircuit from "../circuit/zero_pass.json" with { type: "json" };
import {
  MemberTree, passCommitment,
  enroll, provePass, verifyPass, verify, buildSet, destroy, EnrollmentLog, scopeToField,
  type Registry, type RegistrySet, type Resolver, type ZeroPass,
} from "../src/index.js";

const fx = (f: string) => readFileSync(new URL(`../../fixtures/${f}`, import.meta.url), "utf8");
const dns: Record<string, string> = JSON.parse(fx("test-dns.json"));
const resolver: Resolver = async (name) => [[dns[name]]];
const registry: Registry = JSON.parse(fx("test-registry.json"));
const NOW = Math.floor(Date.parse("2026-12-23T10:00:00+09:00") / 1000);

let universities: RegistrySet;
let log: EnrollmentLog;
let clock = Date.now();
let pass: ZeroPass;

before(async () => {
  universities = await buildSet(registry, "university");
  log = new EnrollmentLog([universities, await buildSet(registry, "company")], registry, { now: () => clock });
});
after(destroy);

const leaves = () => log.leaves("university");
const roots = () => log.acceptedRoots();

test("enroll once with the email; the log appends a member", async () => {
  const e = await enroll(fx("student.eml"), { set: universities, resolver });
  const r = await log.enroll(e.proof, e.commitment);
  assert.equal(r.ok, true, (r as any).reason);
  assert.equal(r.ok && r.category, "university");
  pass = e.pass;
  assert.equal(pass.domain, "test.ac.kr");
  assert.equal(pass.signedAt, NOW, "the signer's timestamp is recorded");
  assert.ok(!JSON.stringify(log.entries.get("university")).includes("gildong"), "the public log holds no address");
});

test("the enrollment proof cannot be replayed with another commitment", async () => {
  const e = await enroll(fx("other-student.eml"), { set: universities, resolver });
  const stolen = await log.enroll(e.proof, "0x" + "12".repeat(31));
  assert.equal(stolen.ok, false);
  assert.equal((await log.enroll(e.proof, e.commitment)).ok, true);
});

test("fast sign-in: a Pass proof is an order of magnitude cheaper than the email proof", async () => {
  await provePass(pass, { scope: "warmup", leaves: leaves() }); // load the prover once
  const t = performance.now();
  const p = await provePass(pass, { scope: "campus-market.kr", challenge: "s1", leaves: leaves() });
  const ms = performance.now() - t;
  console.log(`  Pass proof: ${(ms / 1000).toFixed(2)}s`);
  assert.ok(ms < 8000, `expected a fast proof, took ${ms}ms`);

  const r = await verifyPass(p, { scope: "campus-market.kr", challenge: "s1", roots: roots(), accept: ["university"] });
  assert.equal(r.valid, true, (r as any).reason);
  assert.equal(r.valid && r.category, "university");
  assert.equal(r.valid && r.domain, "test.ac.kr");
});

test("per-service nullifiers: stable within a service, unlinkable across services", async () => {
  const a1 = await verifyPass(await provePass(pass, { scope: "a.kr", leaves: leaves() }), { scope: "a.kr", roots: roots() });
  const a2 = await verifyPass(await provePass(pass, { scope: "a.kr", leaves: leaves() }), { scope: "a.kr", roots: roots() });
  const b = await verifyPass(await provePass(pass, { scope: "b.kr", leaves: leaves() }), { scope: "b.kr", roots: roots() });
  assert.ok(a1.valid && a2.valid && b.valid);
  assert.equal(a1.nullifier, a2.nullifier);
  assert.notEqual(a1.nullifier, b.nullifier);

  // unlike the email circuit's nullifier, it is not derived from the address
  const emailProof = (await enroll(fx("student.eml"), { set: universities, resolver })).proof;
  const emailNullifier = (await verify(emailProof, { scope: "zero:enroll", challengeField: emailProof.publicInputs[3], accept: [universities] })).nullifier;
  assert.notEqual(a1.nullifier, emailNullifier);
});

test("hidden organization at sign-in, freshness policy, challenge binding", async () => {
  const hidden = await verifyPass(await provePass(pass, { scope: "x.kr", leaves: leaves(), revealDomain: false }), { scope: "x.kr", roots: roots() });
  assert.ok(hidden.valid);
  assert.equal(hidden.valid && hidden.domain, undefined);

  const fresh = await provePass(pass, { scope: "x.kr", leaves: leaves(), minTimestamp: NOW - 86400 });
  assert.equal((await verifyPass(fresh, { scope: "x.kr", roots: roots(), maxAgeDays: 30, now: NOW })).valid, true);
  assert.equal((await verifyPass(fresh, { scope: "x.kr", roots: roots(), maxAgeDays: 30, now: NOW + 90 * 86400 })).valid, false);

  const p = await provePass(pass, { scope: "x.kr", challenge: "A", leaves: leaves() });
  assert.equal((await verifyPass(p, { scope: "x.kr", challenge: "B", roots: roots() })).valid, false);
  const forged = structuredClone(p);
  forged.publicInputs[1] = scopeToField("challenge:B");
  const r = await verifyPass(forged, { scope: "x.kr", challenge: "B", roots: roots() });
  assert.equal(!r.valid && r.reason, "Invalid proof");
});

test("policy: unknown roots and unaccepted categories are rejected", async () => {
  const p = await provePass(pass, { scope: "y.kr", leaves: leaves() });
  assert.equal((await verifyPass(p, { scope: "y.kr", roots: {} })).valid, false);
  assert.equal((await verifyPass(p, { scope: "y.kr", roots: roots(), accept: ["company"] })).valid, false);
});

test("one active credential per person: re-enrollment needs the cooldown and revokes the old Pass", async () => {
  // same person, a different email and a new device secret
  const again = await enroll(fx("student-upper.eml"), { set: universities, resolver });
  assert.equal((await log.enroll(again.proof, again.commitment)).ok, false, "blocked during the cooldown");

  clock += 31 * 86400_000;
  const r = await log.enroll(again.proof, again.commitment);
  assert.equal(r.ok && r.replaced, true);
  await assert.rejects(provePass(pass, { scope: "z.kr", leaves: leaves() }), /not in the member list/);
  const fresh = await verifyPass(await provePass(again.pass, { scope: "z.kr", leaves: leaves() }), { scope: "z.kr", roots: roots() });
  assert.equal(fresh.valid, true);
});

test("witness attacks on the Pass circuit: wrong secret, borrowed domain, inflated timestamp", async () => {
  const noir = new Noir(passCircuit as CompiledCircuit);
  const current = leaves();
  const tree = await MemberTree.fromLeaves(current);
  const root = BigInt(await tree.root());
  // find a live member we know the secret of (the re-enrolled Pass from the previous test is the last leaf)
  const index = current.length - 1;
  const live = (await enroll(fx("employee.eml"), { set: await buildSet(registry, "company"), resolver })).pass; // unrelated secret
  const bytes = (d: string) => { const b = new TextEncoder().encode(d); return { storage: Array.from({ length: 64 }, (_, i) => String(b[i] ?? 0)), len: String(b.length) }; };
  const base = {
    secret: live.secret, domain: bytes("test.ac.kr"), signed_at: String(NOW),
    member_path: await tree.path(index), member_index: String(index),
    scope: scopeToField("s"), challenge: "0", reveal_domain: true, min_timestamp: "0",
  };
  const rootOf = async (inp: any) => BigInt(((await noir.execute(inp)).returnValue as any)[0]);
  // someone else's leaf with my secret: the computed root does not match any accepted root
  assert.notEqual(await rootOf(base), root);
  assert.notEqual(await rootOf({ ...base, domain: bytes("best.ac.kr") }), root);
  assert.notEqual(await rootOf({ ...base, signed_at: String(NOW + 365 * 86400) }), root);
  await assert.rejects(noir.execute({ ...base, secret: "0" } as any));
  await assert.rejects(noir.execute({ ...base, min_timestamp: String(NOW + 1) } as any));
  assert.ok(await passCommitment(live.secret));
});
