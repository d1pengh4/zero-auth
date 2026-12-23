/**
 * Build the Korean organization DKIM registry from live DNS.
 * DNS cannot list selectors, so we probe the ones common to Google Workspace, Microsoft 365 and self-hosted MTAs.
 * New selectors are added as real student emails are observed (`selector` is printed during proving).
 *
 * Hardening:
 *  - every key is fetched from three independent resolvers (system, Google DoH, Cloudflare DoH) and only
 *    accepted when they agree, so one poisoned resolver cannot plant a key in the trust anchor
 *  - keys are never silently replaced: firstSeen/lastSeen are tracked, rotated-out keys stay valid for a
 *    grace period (mail signed just before a rotation still verifies), revoked keys (empty p=) are dropped
 *  - ESP-hosted selectors are rejected (see below)
 *
 *   npm run registry               # probe all organizations in registry/orgs.json
 *   npm run registry -- snu.ac.kr  # probe one domain
 *   (run scripts/discover-selectors.ts first to find non-standard selector names)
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

type Probe = { esp: string } | { revoked: true } | { pem: string; bits: number } | { conflict: string[] } | undefined;

// Selector names that conventionally belong to bulk/marketing systems even without an ESP CNAME
// (Mailchimp's k2/k3, self-hosted "EMS" mass-mail servers, newsletters).
const BULK_SELECTOR = /^(k[23]|ems|ems\d+|newsletter|news|marketing|mkt|bulk|campaign|promo|edm|mass)$/i;

async function doh(server: string, name: string): Promise<string[] | undefined> {
  try {
    const url = `${server}?name=${encodeURIComponent(name)}&type=TXT`;
    const res = await fetch(url, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(8000) });
    const body = (await res.json()) as { Status: number; Answer?: { type: number; data: string }[] };
    if (body.Status !== 0) return [];
    return (body.Answer ?? []).filter((a) => a.type === 16).map((a) => a.data.replace(/"\s*"/g, "").replace(/"/g, ""));
  } catch {
    return undefined; // resolver unavailable, not "no record"
  }
}

function keyOf(records: string[] | undefined) {
  if (!records) return undefined;
  const rec = records.find((r) => /(^|;)\s*p=/.test(r));
  if (!rec) return "";
  return rec.match(/(?:^|;)\s*p=([A-Za-z0-9+/=]*)/)?.[1] ?? "";
}

async function probe(domain: string, selector: string): Promise<Probe> {
  const name = `${selector}._domainkey.${domain}`;
  const cname = await resolveCname(name).then((r) => r[0], () => undefined);
  if (cname && ESP.test(cname)) return { esp: cname };

  const answers = await Promise.all([
    resolveTxt(name).then((r) => r.map((c) => c.join("")), (e) => (e.code === "ENOTFOUND" || e.code === "ENODATA" ? [] : undefined)),
    doh("https://dns.google/resolve", name),
    doh("https://cloudflare-dns.com/dns-query", name),
  ]);
  const keys = answers.map(keyOf).filter((k): k is string => k !== undefined);
  if (keys.length < 2) return; // not enough independent answers to trust
  const distinct = [...new Set(keys)];
  if (distinct.length > 1) return { conflict: distinct.map((k) => k.slice(0, 12)) };
  const p = distinct[0];
  if (!p) {
    // a published record with an empty p= means the key was revoked (RFC 6376 3.6.1)
    return answers.some((a) => a?.some((r) => /(^|;)\s*p=\s*(;|$)/.test(r))) ? { revoked: true } : undefined;
  }
  const pem = `-----BEGIN PUBLIC KEY-----\n${p}\n-----END PUBLIC KEY-----`;
  try {
    return { pem, bits: forge.pki.publicKeyFromPem(pem).n.bitLength() };
  } catch {
    return;
  }
}

for (const uni of registry) {
  if (only && uni.domain !== only && uni.category !== only) continue;
  const found: string[] = [];
  for (const selector of [...new Set([...SELECTORS, ...((uni as { selectors?: string[] }).selectors ?? [])])]) {
    if (BULK_SELECTOR.test(selector)) {
      found.push(`${selector}(bulk✗)`);
      continue;
    }
    const key = await probe(uni.domain, selector);
    if (!key) continue;
    if ("esp" in key) {
      found.push(`${selector}(ESP:${key.esp.split(".").slice(-2).join(".")}✗)`);
      continue;
    }
    if ("conflict" in key) {
      found.push(`${selector}(resolvers disagree✗)`);
      console.warn(`  ! ${selector}._domainkey.${uni.domain}: resolvers returned different keys ${key.conflict.join(" / ")}`);
      continue;
    }
    if ("revoked" in key) {
      for (const k of uni.keys.filter((k) => k.selector === selector && !k.revoked)) k.revoked = today;
      found.push(`${selector}(revoked)`);
      continue;
    }
    found.push(`${selector}(${key.bits})`);
    if (key.bits !== 1024 && key.bits !== 2048) continue; // circuits exist for these sizes only
    const hashes = await hashDkimKey(key.pem);
    const existing = uni.keys.find((k) => k.keyHash === hashes.keyHash);
    if (existing) {
      existing.lastSeen = today;
      delete existing.revoked;
    } else {
      // a new key under a known selector means rotation: the old one stays valid until its grace period ends
      uni.keys.push({ selector, ...hashes, firstSeen: today, lastSeen: today });
    }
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
