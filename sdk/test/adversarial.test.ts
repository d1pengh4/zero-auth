/**
 * Witness-level attacks: a malicious prover controls every private input, so tamper with them directly
 * and check the circuit refuses (or commits to something the verifier rejects). No proving needed.
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import c2048 from "../circuit/zero_email_2048.json" with { type: "json" };
import { buildSet, membership, prepareEmailInputs, destroyHasher, type Registry, type RegistrySet, type Resolver } from "../src/index.js";

const fx = (f: string) => readFileSync(new URL(`../../fixtures/${f}`, import.meta.url), "utf8");
const dns: Record<string, string> = JSON.parse(fx("test-dns.json"));
const resolver: Resolver = async (name) => [[dns[name]]];
const registry: Registry = JSON.parse(fx("test-registry.json"));
const noir = new Noir(c2048 as CompiledCircuit);
const NOW = Math.floor(Date.parse("2026-12-23T10:00:00+09:00") / 1000);

let set: RegistrySet;
let base: Record<string, any>;
let header: string;

before(async () => {
  set = await buildSet(registry, "university");
  base = (await prepareEmailInputs(fx("student.eml"), { scope: "s", set, resolver })).inputs;
  header = Buffer.from(base.header.storage.slice(0, Number(base.header.len)).map(Number)).toString("latin1");
});

const run = (patch: (i: Record<string, any>) => void) => {
  const inputs = structuredClone(base);
  patch(inputs);
  return noir.execute(inputs as any);
};
const rootOf = (r: Awaited<ReturnType<typeof run>>) => BigInt((r.returnValue as any)[0]);
const seq = (index: number, length: number) => ({ index: String(index), length: String(length) });

test("honest witness executes and commits to the registry root", async () => {
  assert.equal(rootOf(await run(() => {})), BigInt(set.root));
});

test("cannot move '@' or claim a second one", async () => {
  await assert.rejects(run((i) => (i.at_index = String(Number(i.at_index) + 1))));
  await assert.rejects(run((i) => (i.at_index = "0")));
});

test("cannot truncate the address (drop leading characters to mint new identities)", async () => {
  await assert.rejects(run((i) => {
    i.from_address_sequence = seq(Number(i.from_address_sequence.index) + 1, Number(i.from_address_sequence.length) - 1);
    i.at_index = String(Number(i.at_index) - 1);
  }));
  // or trailing characters of the domain
  await assert.rejects(run((i) => (i.from_address_sequence = seq(Number(i.from_address_sequence.index), Number(i.from_address_sequence.length) - 1))));
});

test("cannot take the address from another header (To:) or from the display name", async () => {
  const to = header.indexOf("\r\nto:") + 2;
  const toAddr = header.indexOf("verify@zero.id");
  await assert.rejects(run((i) => {
    i.from_header_sequence = seq(to, header.indexOf("\r\n", to) - to);
    i.from_address_sequence = seq(toAddr, "verify@zero.id".length);
    i.at_index = "6";
  }));
  await assert.rejects(run((i) => (i.from_address_sequence = seq(toAddr, "verify@zero.id".length))));
});

test("cannot stretch the From field over the next header line", async () => {
  await assert.rejects(run((i) => (i.from_header_sequence = seq(Number(i.from_header_sequence.index), Number(i.from_header_sequence.length) + 10))));
});

test("cannot alter a single signed header byte", async () => {
  await assert.rejects(run((i) => {
    const k = Number(i.from_address_sequence.index);
    i.header.storage[k] = String(Number(i.header.storage[k]) ^ 1);
  }));
});

test("cannot borrow another organization's registry slot", async () => {
  const other = set.leaves.findIndex((l) => l.domain === "other.ac.kr");
  const path = membership(set, "other.ac.kr", 2048, set.leaves[other].keyHash)!;
  const r = await run((i) => {
    i.registry_path = path.path;
    i.registry_index = String(path.index);
  });
  assert.notEqual(rootOf(r), BigInt(set.root), "root must not match: leaf binds key AND domain");
});

test("hidden mode discloses nothing about the domain", async () => {
  const r = await run((i) => (i.reveal_domain = false));
  const domain = (r.returnValue as any)[1];
  assert.equal(Number(domain.len), 0);
  assert.ok(domain.storage.every((b: string) => BigInt(b) === 0n));
});

test("freshness: cannot claim a newer time than the signer stamped", async () => {
  await run((i) => (i.min_timestamp = String(NOW - 86400))); // honest: signed at NOW
  await assert.rejects(run((i) => (i.min_timestamp = String(NOW + 86400))));
});

test("freshness: cannot use a fake 't=' from the attacker-controlled Subject", async () => {
  const old = (await prepareEmailInputs(fx("student-tsubject.eml"), { scope: "s", set, resolver })).inputs;
  const h = Buffer.from(old.header.storage.slice(0, Number(old.header.len)).map(Number)).toString("latin1");
  const fake = h.indexOf("; t=9999999999") + 2;
  assert.ok(fake > 2);
  const inputs = structuredClone(old) as Record<string, any>;
  inputs.timestamp_index = String(fake);
  inputs.min_timestamp = String(NOW - 30 * 86400);
  await assert.rejects(noir.execute(inputs as any));
  // pointing the DKIM field at the Subject line instead fails too
  inputs.dkim_header_sequence = seq(h.indexOf("\r\nsubject:") + 2, 40);
  await assert.rejects(noir.execute(inputs as any));
});

test("anonymous mode cannot run without a device secret (would collapse every pseudonym to one value)", async () => {
  await assert.rejects(run((i) => { i.anonymous = true; i.secret = "0"; }));
  await run((i) => { i.anonymous = true; i.secret = "0x1234"; });
});

test("simple canonicalization: the From field cannot be cut at a fold", async () => {
  const simple = (await prepareEmailInputs(fx("student-simple.eml"), { scope: "s", set, resolver })).inputs as Record<string, any>;
  await noir.execute(simple as any); // honest
  const h = Buffer.from(simple.header.storage.slice(0, Number(simple.header.len)).map(Number)).toString("latin1");
  const start = Number(simple.from_header_sequence.index);
  const fold = h.indexOf("\r\n ", start);
  assert.ok(fold > start);
  const cut = structuredClone(simple);
  cut.from_header_sequence = seq(start, fold - start); // "From: Hong Gildong" only
  await assert.rejects(noir.execute(cut as any), /folded line|outside|follow/);
  // nor can a fake header line be smuggled in by pretending a fold is a new field
  const fake = structuredClone(simple);
  fake.from_header_sequence = seq(fold + 2, Number(simple.from_header_sequence.length) - (fold + 2 - start));
  await assert.rejects(noir.execute(fake as any));
});

test("after", async () => destroyHasher());
