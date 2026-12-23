/**
 * Validate the pipeline on real DKIM-signed mail from production servers.
 *   npx tsx scripts/real-mail.ts a.eml b.eml ...
 * Uses live DNS, falling back to the zk-email DKIM archive for rotated keys. Each mail's key is put in an
 * ad-hoc registry set, then the circuit is executed (witness generation = every constraint checked).
 */
import { readFileSync } from "node:fs";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { resolveDNSFromZKEmailArchive } from "@zk-email/helpers/dist/dkim/dns-archive.js";
import { resolveTxt } from "node:dns/promises";
import { DkimVerifier } from "@zk-email/helpers/dist/dkim/dkim-verifier.js";
import { writeToStream } from "@zk-email/helpers/dist/dkim/tools.js";
import c1024 from "../circuit/zero_email_1024.json" with { type: "json" };
import c2048 from "../circuit/zero_email_2048.json" with { type: "json" };
import { buildSet, hashDkimKey, inspectEmail, prepareEmailInputs, destroyHasher, type Resolver, type Registry } from "../src/index.js";

const zeroRegistry: Registry = JSON.parse(readFileSync(new URL("../../registry/orgs.json", import.meta.url), "utf8"));

const resolver: Resolver = async (name, type) => {
  try {
    const r = (await resolveTxt(name)).map((c) => c.join(""));
    if (r.some((x) => /p=[A-Za-z0-9]/.test(x))) return [r];
  } catch {}
  return [await resolveDNSFromZKEmailArchive(name, type)] as any;
};

for (const file of process.argv.slice(2)) {
  const eml = readFileSync(file);
  const name = file.split("/").pop();
  try {
    const v = new DkimVerifier({ resolver, skipBodyHash: true });
    await writeToStream(v, eml as any);
    const from = v.headerFrom[0]?.split("@")[1]?.toLowerCase();
    const res = v.results.find((r: any) => r.signingDomain?.toLowerCase() === from);
    if (!res || res.status.result !== "pass") throw new Error(`DKIM ${res?.status.comment ?? "no signature for From domain"}`);
    const headerLen = res.status.signature_header.length;
    const inRegistry = (await inspectEmail(eml, { registry: zeroRegistry, resolver })).matches.map((m) => m.organization);
    const registry: Registry = [{ domain: from, name: from, category: "test", keys: [{ selector: res.selector, ...(await hashDkimKey(res.publicKey.toString())) }] }];
    const set = await buildSet(registry, "test");
    const prep = await prepareEmailInputs(eml, { scope: "real", set, resolver });
    const circuit = (prep.keyBits === 1024 ? c1024 : c2048) as CompiledCircuit;
    const { returnValue } = await new Noir(circuit).execute(prep.inputs as any);
    const root = BigInt((returnValue as any)[0]);
    let fresh = "no t= (freshness unavailable)";
    if (prep.signedAt) {
      const r2 = await new Noir(circuit).execute({ ...prep.inputs, min_timestamp: String(prep.signedAt - 1) } as any);
      fresh = `t=${prep.signedAt} freshness OK (${BigInt((r2.returnValue as any)[0]) === root})`;
    }
    console.log(`✓ ${name}: ${from} ${prep.keyBits}-bit s=${prep.selector}, signed header ${headerLen}B, root match=${root === BigInt(set.root)}, ${fresh}, ZERO registry: ${inRegistry.length ? "✓ " + inRegistry.join(",") : "✗ not registered"}`);
  } catch (e) {
    console.log(`✗ ${name}: ${(e as Error).message.slice(0, 160)}`);
  }
}
await destroyHasher();
