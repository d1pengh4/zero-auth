/** The verifier service end to end: challenge issuance, sign-up, duplicate and replay rejection. */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { prove, buildSet, destroy, type Registry, type RegistrySet, type Resolver, type ZeroProof } from "../src/index.js";

const fx = (f: string) => readFileSync(new URL(`../../fixtures/${f}`, import.meta.url), "utf8");
const dns: Record<string, string> = JSON.parse(fx("test-dns.json"));
const resolver: Resolver = async (name) => [[dns[name]]];
const DB = join(tmpdir(), `zero-test-${process.pid}.json`);
process.env.ZERO_REGISTRY = new URL("../../fixtures/test-registry.json", import.meta.url).pathname;
process.env.ZERO_DB = DB;

let base: string;
let set: RegistrySet;
let close: () => void;

before(async () => {
  const { server } = await import("../examples/verifier-server.js");
  await new Promise<void>((r) => server.listen(0, r));
  base = `http://127.0.0.1:${(server.address() as any).port}`;
  close = () => server.close();
  set = await buildSet(JSON.parse(fx("test-registry.json")) as Registry, "university");
});
after(async () => {
  close();
  rmSync(DB, { force: true });
  await destroy();
});

const challenge = async () => (await (await fetch(`${base}/challenge`)).json()).challenge as string;
const signup = async (proof: ZeroProof, c: string) => {
  const r = await fetch(`${base}/signup`, { method: "POST", body: JSON.stringify({ proof, challenge: c }) });
  return { status: r.status, body: await r.json() };
};

test("sign-up, duplicate person, replayed proof", async () => {
  const c1 = await challenge();
  const p1 = await prove(fx("student.eml"), { scope: "campus-market.kr", challenge: c1, set, resolver });
  const ok = await signup(p1, c1);
  assert.equal(ok.status, 201, JSON.stringify(ok.body));
  assert.equal(ok.body.member.organization, "테스트대학교");
  assert.ok(!readFileSync(DB, "utf8").includes("gildong"), "the service stores no address");

  // the same proof again: its challenge was consumed
  assert.equal((await signup(p1, c1)).status, 400);
  // a stolen proof presented with a fresh challenge: bound to the old session
  const stolen = await signup(p1, await challenge());
  assert.equal(stolen.status, 400);
  assert.match(stolen.body.error, /challenge/);

  // the same person with another email and a fresh session: duplicate
  const c2 = await challenge();
  const p2 = await prove(fx("student-upper.eml"), { scope: "campus-market.kr", challenge: c2, set, resolver });
  assert.equal((await signup(p2, c2)).status, 409);

  // garbage input is rejected cleanly
  assert.equal((await signup({ version: 2, keyBits: 2048, proof: "AAAA", publicInputs: ["0x1"] } as ZeroProof, await challenge())).status, 400);
});
