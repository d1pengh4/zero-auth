/** Precompute verification keys (embedded in the SDK) so servers verify in milliseconds. */
import { writeFileSync } from "node:fs";
import { UltraHonkBackend } from "@aztec/bb.js";
import c1024 from "../circuit/zero_email_1024.json" with { type: "json" };
import c2048 from "../circuit/zero_email_2048.json" with { type: "json" };
import c1024L from "../circuit/zero_email_1024_large.json" with { type: "json" };
import c2048L from "../circuit/zero_email_2048_large.json" with { type: "json" };
import cPass from "../circuit/zero_pass.json" with { type: "json" };

const out: Record<string, string> = {};
for (const [bits, circuit] of [["1024", c1024], ["2048", c2048], ["1024-large", c1024L], ["2048-large", c2048L], ["pass", cPass]] as const) {
  const backend = new UltraHonkBackend(circuit.bytecode, { threads: 4 });
  out[bits] = Buffer.from(await backend.getVerificationKey()).toString("base64");
  await backend.destroy();
}
writeFileSync(new URL("../circuit/vks.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log("vks.json written");
