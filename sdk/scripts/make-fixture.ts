/**
 * Generate a DKIM-signed test email from a fake university (test.ac.kr) plus a matching registry.
 * Lets the full prove/verify flow run offline without a real student mailbox.
 */
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dkimSign } from "mailauth";
import { hashDkimKey, type Registry } from "../src/index.js";

const OUT = new URL("../../fixtures/", import.meta.url);
const DOMAIN = "test.ac.kr";
const SELECTOR = "zero2026";

function keypair(bits: number) {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: bits });
  return {
    priv: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    pub: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}
const k2048 = keypair(2048);
const k1024 = keypair(1024);
// most Korean universities still publish 1024-bit DKIM keys, so both sizes are first-class
const SELECTOR_1024 = "zero1024";

async function signed(from: string, subject: string, key = k2048, selector = SELECTOR) {
  const message = [
    `From: Hong Gildong <${from}>`,
    `To: verify@zero.id`,
    `Subject: ${subject}`,
    `Date: Wed, 23 Dec 2026 10:00:00 +0900`,
    `Message-ID: <${Math.random().toString(36).slice(2)}@${DOMAIN}>`,
    `MIME-Version: 1.0`,
    `Content-Type: text/plain; charset=utf-8`,
    ``,
    `ZERO student verification`,
    ``,
  ].join("\r\n");
  const res = await dkimSign(message, {
    canonicalization: "relaxed/relaxed",
    signatureData: [{ signingDomain: DOMAIN, selector, privateKey: key.priv, algorithm: "rsa-sha256" }],
  });
  if (res.errors?.length) throw new Error(JSON.stringify(res.errors));
  return res.signatures + message;
}

mkdirSync(OUT, { recursive: true });
writeFileSync(new URL("student.eml", OUT), await signed("gildong@test.ac.kr", "hello"));
// same student, different capitalisation and a different email: must produce the same nullifier
writeFileSync(new URL("student-upper.eml", OUT), await signed("GilDong@Test.AC.KR", "second mail"));
writeFileSync(new URL("other-student.eml", OUT), await signed("chulsoo@test.ac.kr", "hi"));
writeFileSync(new URL("student-1024.eml", OUT), await signed("gildong@test.ac.kr", "legacy key", k1024, SELECTOR_1024));

const registry: Registry = [
  {
    domain: DOMAIN,
    name: "테스트대학교",
    keys: [
      { selector: SELECTOR, ...(await hashDkimKey(k2048.pub)) },
      { selector: SELECTOR_1024, ...(await hashDkimKey(k1024.pub)) },
    ],
  },
];
writeFileSync(new URL("test-registry.json", OUT), JSON.stringify(registry, null, 2) + "\n");

// DNS TXT record values for the offline resolver used in tests
const txt = (pem: string) => `v=DKIM1; k=rsa; p=${pem.replace(/-----[^-]+-----|\s/g, "")}`;
const dns = {
  [`${SELECTOR}._domainkey.${DOMAIN}`]: txt(k2048.pub),
  [`${SELECTOR_1024}._domainkey.${DOMAIN}`]: txt(k1024.pub),
};
writeFileSync(new URL("test-dns.json", OUT), JSON.stringify(dns, null, 2) + "\n");
console.log("fixtures written to", OUT.pathname);
