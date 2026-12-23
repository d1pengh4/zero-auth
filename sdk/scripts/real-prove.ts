/**
 * Full end-to-end on real mail against the real ZERO registry: inspect, prove, verify.
 *   npx tsx scripts/real-prove.ts mail.eml
 * Live DNS with zk-email archive fallback for keys rotated since the mail was sent.
 */
import { readFileSync } from "node:fs";
import { resolveTxt } from "node:dns/promises";
import { resolveDNSFromZKEmailArchive } from "@zk-email/helpers/dist/dkim/dns-archive.js";
import { buildSet, destroy, inspectEmail, prove, verify, type Registry, type Resolver } from "../src/index.js";

const registry: Registry = JSON.parse(readFileSync(new URL("../../registry/orgs.json", import.meta.url), "utf8"));
const resolver: Resolver = async (name, type) => {
  try {
    const r = (await resolveTxt(name)).map((c) => c.join(""));
    if (r.some((x) => /p=[A-Za-z0-9]/.test(x))) return [r];
  } catch {}
  return [await resolveDNSFromZKEmailArchive(name, type)] as any;
};

for (const file of process.argv.slice(2)) {
  const eml = readFileSync(file);
  const info = await inspectEmail(eml, { registry, resolver });
  const tag = file.split("/").pop();
  console.log(`${tag}: ${info.domain} s=${info.selector} ${info.keyBits}-bit, header ${info.signedHeaderBytes}B${info.large ? " (large circuit)" : ""}, t=${info.signedAt ?? "-"}, registry=${info.matches.map((m) => `${m.organization}/${m.category}`).join(",") || "none"}`);
  if (info.problems.length || !info.matches.length) {
    console.log(`  skip: ${info.problems[0] ?? "not registered"}`);
    continue;
  }
  const set = await buildSet(registry, info.matches[0].category);
  for (const revealDomain of [true, false]) {
    const t = performance.now();
    const p = await prove(eml, { scope: "real-test", challenge: "c", set, revealDomain, inspection: info, minTimestamp: info.signedAt ? info.signedAt - 60 : 0, threads: 4 });
    const took = ((performance.now() - t) / 1000).toFixed(1);
    const r = await verify(p, { scope: "real-test", challenge: "c", accept: [set], registry });
    console.log(`  ${revealDomain ? "disclosed" : "hidden   "}: valid=${r.valid} ${r.organization ?? r.category} fresh=${!!r.freshSince} large=${!!p.large} prove=${took}s ${r.reason ?? ""}`);
  }
}
await destroy();
