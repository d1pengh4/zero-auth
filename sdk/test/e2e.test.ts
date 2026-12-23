import { test, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { proveStudent, verifyStudent, destroy, type Registry, type Resolver, type StudentProof } from "../src/index.js";

const fx = (f: string) => readFileSync(new URL(`../../fixtures/${f}`, import.meta.url), "utf8");
const dns: Record<string, string> = JSON.parse(fx("test-dns.json"));
const resolver: Resolver = async (name) => {
  if (!dns[name]) throw Object.assign(new Error(`ENOTFOUND ${name}`), { code: "ENOTFOUND" });
  return [[dns[name]]];
};
const registry: Registry = JSON.parse(fx("test-registry.json"));
const SCOPE = "campus-market.kr";

after(destroy);

let proof: StudentProof;

test("proves and verifies a student without revealing the address", async () => {
  proof = await proveStudent(fx("student.eml"), { scope: SCOPE, resolver });
  assert.ok(!JSON.stringify(proof).includes("gildong"), "proof must not contain the email address");

  const r = await verifyStudent(proof, { scope: SCOPE, registry });
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.domain, "test.ac.kr");
  assert.equal(r.university, "테스트대학교");
  assert.equal(r.keyBits, 2048);
  assert.match(r.nullifier!, /^0x[0-9a-f]{64}$/);
});

test("same student, different email and casing -> same nullifier (no duplicate accounts)", async () => {
  const p2 = await proveStudent(fx("student-upper.eml"), { scope: SCOPE, resolver });
  const [a, b] = await Promise.all([verifyStudent(proof, { scope: SCOPE, registry }), verifyStudent(p2, { scope: SCOPE, registry })]);
  assert.equal(b.valid, true, b.reason);
  assert.equal(a.nullifier, b.nullifier);
});

test("different student -> different nullifier", async () => {
  const p3 = await proveStudent(fx("other-student.eml"), { scope: SCOPE, resolver });
  const r = await verifyStudent(p3, { scope: SCOPE, registry });
  const a = await verifyStudent(proof, { scope: SCOPE, registry });
  assert.equal(r.valid, true, r.reason);
  assert.notEqual(r.nullifier, a.nullifier);
});

test("different service -> unlinkable nullifier, and proof cannot be replayed across services", async () => {
  const other = await proveStudent(fx("student.eml"), { scope: "another-service.kr", resolver });
  const r = await verifyStudent(other, { scope: "another-service.kr", registry });
  const a = await verifyStudent(proof, { scope: SCOPE, registry });
  assert.equal(r.valid, true, r.reason);
  assert.notEqual(r.nullifier, a.nullifier);

  const replay = await verifyStudent(proof, { scope: "another-service.kr", registry });
  assert.equal(replay.valid, false);
  assert.match(replay.reason!, /scope/);
});

test("rejects keys that are not in the university registry", async () => {
  const r = await verifyStudent(proof, { scope: SCOPE, registry: [] });
  assert.equal(r.valid, false);
  assert.match(r.reason!, /not registered/);
});

test("rejects tampered public inputs (claiming another university)", async () => {
  const forged = structuredClone(proof);
  // rewrite domain "test.ac.kr" -> "best.ac.kr" and register the real key under the fake domain
  forged.publicInputs[3] = "0x" + "b".charCodeAt(0).toString(16).padStart(64, "0");
  const fakeRegistry: Registry = [{ ...registry[0], domain: "best.ac.kr", name: "가짜대학교" }];
  const r = await verifyStudent(forged, { scope: SCOPE, registry: fakeRegistry });
  assert.equal(r.valid, false);
  assert.equal(r.reason, "Invalid proof");
});

test("rejects an email whose content was modified after signing", async () => {
  const tampered = fx("student.eml").replace("gildong@test.ac.kr", "imposter@test.ac.kr");
  await assert.rejects(proveStudent(tampered, { scope: SCOPE, resolver }), /DKIM verification failed/);
});

test("1024-bit DKIM keys (most Korean universities) -> same student, same nullifier", async () => {
  const p = await proveStudent(fx("student-1024.eml"), { scope: SCOPE, resolver });
  assert.equal(p.keyBits, 1024);
  const [r, a] = await Promise.all([verifyStudent(p, { scope: SCOPE, registry }), verifyStudent(proof, { scope: SCOPE, registry })]);
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.nullifier, a.nullifier);

  const strict = await verifyStudent(p, { scope: SCOPE, registry, minKeyBits: 2048 });
  assert.equal(strict.valid, false);

  // lying about the key size must not pass: registry entry is bound to the circuit size
  const lied = await verifyStudent({ ...p, keyBits: 2048 }, { scope: SCOPE, registry });
  assert.equal(lied.valid, false);
});
