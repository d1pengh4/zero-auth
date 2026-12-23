/** Precompute verification keys so servers verify in milliseconds instead of rebuilding them per proof. */
import { writeFileSync } from "node:fs";
import { UltraHonkBackend } from "@aztec/bb.js";
import c1024 from "../circuit/zero_student_1024.json" with { type: "json" };
import c2048 from "../circuit/zero_student_2048.json" with { type: "json" };

for (const [bits, circuit] of [[1024, c1024], [2048, c2048]] as const) {
  const backend = new UltraHonkBackend(circuit.bytecode, { threads: 4 });
  const vk = await backend.getVerificationKey();
  writeFileSync(new URL(`../circuit/zero_student_${bits}.vk`, import.meta.url), vk);
  await backend.destroy();
  console.log(`${bits}: vk ${vk.length} bytes`);
}
