/** Precompute verification keys (embedded in the SDK) so servers verify in milliseconds. */
import { writeFileSync } from "node:fs";
import { UltraHonkBackend } from "@aztec/bb.js";
import c1024 from "../circuit/zero_email_1024.json" with { type: "json" };
import c2048 from "../circuit/zero_email_2048.json" with { type: "json" };

const out: Record<string, string> = {};
for (const [bits, circuit] of [[1024, c1024], [2048, c2048]] as const) {
  const backend = new UltraHonkBackend(circuit.bytecode, { threads: 4 });
  out[bits] = Buffer.from(await backend.getVerificationKey()).toString("base64");
  await backend.destroy();
}
writeFileSync(new URL("../circuit/vks.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log("vks.json written");
