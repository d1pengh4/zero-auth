/**
 * Build the Korean university DKIM registry from live DNS.
 * DNS cannot list selectors, so we probe the ones common to Google Workspace, Microsoft 365 and self-hosted MTAs.
 * New selectors are added as real student emails are observed (`selector` is printed during proving).
 *
 *   npm run registry               # probe all universities in registry/universities.json
 *   npm run registry -- snu.ac.kr  # probe one domain
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolveTxt } from "node:dns/promises";
import forge from "node-forge";
import { hashDkimKey, type Registry } from "../src/index.js";

const FILE = new URL("../../registry/universities.json", import.meta.url);
const SELECTORS = ["google", "selector1", "selector2", "default", "dkim", "mail", "s1", "s2", "k1", "key1", "smtp", "dkim1", "s1024", "s2048"];

const registry: Registry = JSON.parse(readFileSync(FILE, "utf8"));
const only = process.argv[2];
const today = new Date().toISOString().slice(0, 10);

async function probe(domain: string, selector: string) {
  const name = `${selector}._domainkey.${domain}`;
  try {
    const records = (await resolveTxt(name)).map((r) => r.join(""));
    const rec = records.find((r) => /p=/.test(r));
    const p = rec?.match(/p=([A-Za-z0-9+/=]+)/)?.[1];
    if (!p) return;
    const pem = `-----BEGIN PUBLIC KEY-----\n${p}\n-----END PUBLIC KEY-----`;
    const bits = forge.pki.publicKeyFromPem(pem).n.bitLength();
    return { pem, bits };
  } catch {
    return;
  }
}

for (const uni of registry) {
  if (only && uni.domain !== only) continue;
  const found: string[] = [];
  for (const selector of SELECTORS) {
    const key = await probe(uni.domain, selector);
    if (!key) continue;
    found.push(`${selector}(${key.bits})`);
    if (key.bits !== 1024 && key.bits !== 2048) continue; // circuits exist for these sizes only
    const hashes = await hashDkimKey(key.pem);
    const existing = uni.keys.find((k) => k.modulusHash === hashes.modulusHash);
    if (existing) existing.seen = today;
    else uni.keys.push({ selector, ...hashes, seen: today });
  }
  console.log(`${uni.domain.padEnd(18)} ${uni.name.padEnd(10)} ${found.join(" ") || "-"}`);
}

writeFileSync(FILE, JSON.stringify(registry, null, 2) + "\n");
const ready = registry.filter((u) => u.keys.length > 0).length;
const strong = registry.filter((u) => u.keys.some((k) => k.bits === 2048)).length;
console.log(`\n${ready}/${registry.length} universities supported (${strong} with a 2048-bit key)`);
