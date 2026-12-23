/**
 * Generate DKIM-signed test emails from fake organizations plus a matching registry.
 * Lets the full prove/verify flow run offline without real mailboxes.
 */
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dkimSign } from "mailauth";
import { hashDkimKey, destroyHasher, type Registry } from "../src/index.js";

const OUT = new URL("../../fixtures/", import.meta.url);
// fixed clock so freshness tests are deterministic
export const NOW = Date.parse("2026-12-23T10:00:00+09:00");

function keypair(bits: number) {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: bits });
  return {
    priv: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    pub: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

const orgs = {
  uni: { domain: "test.ac.kr", name: "테스트대학교", category: "university", selector: "zero2026", key: keypair(2048) },
  // most Korean universities still publish 1024-bit DKIM keys, so both sizes are first-class
  uni1024: { domain: "test.ac.kr", name: "테스트대학교", category: "university", selector: "zero1024", key: keypair(1024) },
  uni2: { domain: "other.ac.kr", name: "다른대학교", category: "university", selector: "s1", key: keypair(2048) },
  corp: { domain: "testcorp.co.kr", name: "테스트전자", category: "company", selector: "selector1", key: keypair(2048) },
} as const;
type Org = (typeof orgs)[keyof typeof orgs];

async function signed(
  org: Org, from: string, subject: string, signTime = new Date(NOW), to = "verify@zero.id",
  canonicalization = "relaxed/relaxed", fromLine = `From: Hong Gildong <${from}>`,
) {
  const message = [
    fromLine,
    `To: ${to}`,
    `Subject: ${subject}`,
    `Date: ${signTime.toUTCString()}`,
    `Message-ID: <${Math.random().toString(36).slice(2)}@${org.domain}>`,
    `MIME-Version: 1.0`,
    `Content-Type: text/plain; charset=utf-8`,
    ``,
    `ZERO verification`,
    ``,
  ].join("\r\n");
  const res = await dkimSign(message, {
    canonicalization,
    signTime,
    signatureData: [{ signingDomain: org.domain, selector: org.selector, privateKey: org.key.priv, algorithm: "rsa-sha256" }],
  });
  if (res.errors?.length) throw new Error(JSON.stringify(res.errors));
  return res.signatures + message;
}

mkdirSync(OUT, { recursive: true });
const w = async (name: string, mail: Promise<string>) => writeFileSync(new URL(name, OUT), await mail);
await w("student.eml", signed(orgs.uni, "gildong@test.ac.kr", "hello"));
// same student, different capitalisation and a different email: must produce the same nullifier
await w("student-upper.eml", signed(orgs.uni, "GilDong@Test.AC.KR", "second mail"));
await w("other-student.eml", signed(orgs.uni, "chulsoo@test.ac.kr", "hi"));
await w("student-1024.eml", signed(orgs.uni1024, "gildong@test.ac.kr", "legacy key"));
await w("student-old.eml", signed(orgs.uni, "gildong@test.ac.kr", "two years ago", new Date(NOW - 730 * 86400_000)));
// attacker-controlled subject that looks like a DKIM timestamp tag
await w("student-tsubject.eml", signed(orgs.uni, "gildong@test.ac.kr", "hi; t=9999999999; x", new Date(NOW - 730 * 86400_000)));
// a reply-all style mail whose signed header exceeds the standard circuit (needs the large one)
const many = Array.from({ length: 24 }, (_, i) => `colleague${i}@test.ac.kr`).join(", ");
await w("student-long.eml", signed(orgs.uni1024, "gildong@test.ac.kr", "Re: [PATCH v3] long thread", new Date(NOW), many));
// simple/simple canonicalization (Korean SpamSniper gateways) with a folded From header
await w("student-simple.eml", signed(orgs.uni, "gildong@test.ac.kr", "simple canon", new Date(NOW), "verify@zero.id", "simple/simple",
  "From: Hong Gildong\r\n <gildong@test.ac.kr>"));
await w("employee.eml", signed(orgs.corp, "younghee@testcorp.co.kr", "work mail"));

const registry: Registry = [];
for (const o of Object.values(orgs)) {
  let entry = registry.find((r) => r.domain === o.domain);
  if (!entry) registry.push((entry = { domain: o.domain, name: o.name, category: o.category, keys: [] }));
  entry.keys.push({ selector: o.selector, ...(await hashDkimKey(o.key.pub)) });
}
writeFileSync(new URL("test-registry.json", OUT), JSON.stringify(registry, null, 2) + "\n");

// DNS TXT records for the offline resolver used in tests and the demo
const dns = Object.fromEntries(
  Object.values(orgs).map((o) => [
    `${o.selector}._domainkey.${o.domain}`,
    `v=DKIM1; k=rsa; p=${o.key.pub.replace(/-----[^-]+-----|\s/g, "")}`,
  ]),
);
writeFileSync(new URL("test-dns.json", OUT), JSON.stringify(dns, null, 2) + "\n");
console.log("fixtures written to", OUT.pathname);
await destroyHasher();
