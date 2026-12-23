/**
 * Build the Korean organization DKIM registry from live DNS.
 * DNS cannot list selectors, so we probe the ones common to Google Workspace, Microsoft 365 and self-hosted MTAs.
 * New selectors are added as real student emails are observed (`selector` is printed during proving).
 *
 *   npm run registry               # probe all organizations in registry/orgs.json
 *   npm run registry -- snu.ac.kr  # probe one domain
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolveCname, resolveTxt } from "node:dns/promises";
import forge from "node-forge";
import { hashDkimKey, buildSet, destroyHasher, type Registry } from "../src/index.js";

const FILE = new URL("../../registry/orgs.json", import.meta.url);
const SELECTORS = ["google", "selector1", "selector2", "default", "dkim", "mail", "s1", "s2", "k1", "key1", "smtp", "dkim1", "s1024", "s2048"];

const registry: Registry = JSON.parse(readFileSync(FILE, "utf8"));
const only = process.argv[2];
const today = new Date().toISOString().slice(0, 10);

// Bulk/marketing senders (ESPs) let anyone with campaign access sign arbitrary From addresses at the
// domain, which would allow minting unlimited identities. Only mailbox providers may anchor credentials.
const ESP = /sendgrid|mailgun|amazonses|mandrillapp|mcsv\.net|mailchimp|sparkpost|postmark|sendinblue|brevo|hubspot|exacttarget|salesforce|klaviyo|zendesk|freshdesk|mailjet|braze|customer\.io|iterable|stibee|marketo|pardot|qualtrics/i;

async function probe(domain: string, selector: string) {
  const name = `${selector}._domainkey.${domain}`;
  const cname = await resolveCname(name).then((r) => r[0], () => undefined);
  if (cname && ESP.test(cname)) return { esp: cname };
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
  if (only && uni.domain !== only && uni.category !== only) continue;
  const found: string[] = [];
  for (const selector of SELECTORS) {
    const key = await probe(uni.domain, selector);
    if (!key) continue;
    if ("esp" in key) {
      found.push(`${selector}(ESP:${key.esp!.split(".").slice(-2).join(".")}✗)`);
      continue;
    }
    found.push(`${selector}(${key.bits})`);
    if (key.bits !== 1024 && key.bits !== 2048) continue; // circuits exist for these sizes only
    const hashes = await hashDkimKey(key.pem);
    const existing = uni.keys.find((k) => k.keyHash === hashes.keyHash);
    if (existing) existing.seen = today;
    else uni.keys.push({ selector, ...hashes, seen: today });
  }
  console.log(`${uni.domain.padEnd(18)} ${uni.name.padEnd(10)} ${found.join(" ") || "-"}`);
}

writeFileSync(FILE, JSON.stringify(registry, null, 2) + "\n");

// publish one Merkle root per category; verifiers pin these roots
const sets: Record<string, { root: string; organizations: number; keys: number; updated: string }> = {};
console.log("");
for (const category of [...new Set(registry.map((o) => o.category))]) {
  const set = await buildSet(registry, category);
  const orgs = registry.filter((o) => o.category === category);
  const ready = orgs.filter((o) => o.keys.length > 0).length;
  sets[category] = { root: set.root, organizations: ready, keys: set.leaves.length, updated: today };
  console.log(`${category.padEnd(11)} ${ready}/${orgs.length} organizations, ${set.leaves.length} keys`);
}
writeFileSync(new URL("../../registry/sets.json", import.meta.url), JSON.stringify(sets, null, 2) + "\n");
await destroyHasher();
