/**
 * DNS cannot enumerate DKIM selectors, so guess: probe a wordlist (global providers, Korean mail hosts,
 * date-style names) against organizations with no registered key. Hits are saved as org.selectors hints;
 * build-registry then fetches them with three-resolver agreement and ESP filtering as usual.
 *
 *   npx tsx scripts/discover-selectors.ts [domain|category|all]
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolveTxt } from "node:dns/promises";

const FILE = new URL("../../registry/orgs.json", import.meta.url);
const registry: { domain: string; category: string; keys: unknown[]; selectors?: string[] }[] = JSON.parse(readFileSync(FILE, "utf8"));
const only = process.argv[2];

const years = ["2019", "2020", "2021", "2022", "2023", "2024", "2025", "2026"];
const WORDS = [
  // global providers and MTAs
  "google", "selector1", "selector2", "default", "dkim", "dkim1", "dkim2", "dkim3", "mail", "mail1", "mail2", "email",
  "s1", "s2", "s3", "k1", "k2", "k3", "key1", "key2", "smtp", "mx", "mta", "mta1", "sig1", "sel1", "sel2", "x", "a1",
  "s1024", "s2048", "dk", "dkimkey", "domainkey", "zoho", "zmail", "protonmail", "protonmail2", "fm1", "fm2", "fm3",
  "everlytickey1", "mxvault", "exchange", "office365", "o365", "postfix", "sendmail", "zimbra", "outbound", "relay",
  "main", "primary", "public", "corp", "web", "webmail", "gw", "gateway", "spam", "securemail", "mimecast", "proofpoint",
  // Korean mail hosts and groupware
  "hiworks", "hiworks1", "gabia", "gabia1", "daou", "daouoffice", "terrace", "terracetech", "mailplug", "cafe24",
  "nhn", "works", "worksmobile", "naverworks", "nworks", "kakaowork", "dooray", "bizmeka", "kt", "ktbiz", "hanmail",
  "daum", "nate", "korea", "kr", "gov", "edu", "univ", "ac", "portal", "mailsvr", "mail01", "mail02", "spam01",
  "smail", "kmail", "jmail", "emc", "tmax", "sicc", "groupware", "gw1", "bizmail", "mails", "mailgw", "ems",
  // found in real Korean mail: Naver Works (SKKU), SpamSniper gateways (UOS), Samsung, SK hynix
  "spamsniper", "sniper", "jiran", "mail20170921", "skhy1", "skhy2",
  // date styles (Gmail-like yyyymmdd, yyyy, dkimYYYY, mailYYYY, sYYYY)
  ...years.flatMap((y) => [y, `dkim${y}`, `mail${y}`, `s${y}`, `k${y}`, `${y}01`, `${y}0101`, `${y}0601`, `spamsniper-${y}`, `spamsniper${y}`]),
];

async function exists(name: string) {
  try {
    return (await resolveTxt(name)).some((r) => /p=[A-Za-z0-9+/]/.test(r.join("")));
  } catch {
    return false;
  }
}

// default: organizations without a key; "all" re-probes everyone (an org can use several mail systems)
const targets = registry.filter((o) => (only === "all" ? true : only ? o.domain === only || o.category === only : o.keys.length === 0));
console.log(`probing ${WORDS.length} selectors x ${targets.length} organizations`);
for (const org of targets) {
  const hits: string[] = [];
  for (let i = 0; i < WORDS.length; i += 25) {
    const batch = WORDS.slice(i, i + 25);
    const found = await Promise.all(batch.map((w) => exists(`${w}._domainkey.${org.domain}`)));
    batch.forEach((w, j) => found[j] && hits.push(w));
  }
  if (hits.length) org.selectors = [...new Set([...(org.selectors ?? []), ...hits])];
  console.log(`${org.domain.padEnd(18)} ${hits.join(" ") || "-"}`);
}
writeFileSync(FILE, JSON.stringify(registry, null, 2) + "\n");
