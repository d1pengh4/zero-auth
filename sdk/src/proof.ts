import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { UltraHonkBackend, BarretenbergVerifier } from "@aztec/bb.js";
import { readFileSync } from "node:fs";
import c1024 from "../circuit/zero_student_1024.json" with { type: "json" };
import c2048 from "../circuit/zero_student_2048.json" with { type: "json" };
import { prepareStudentInputs, type KeyBits, type Resolver } from "./inputs.js";
import { scopeToField } from "./scope.js";
import { findUniversity, toHex, type Registry } from "./registry.js";

const MAX_DOMAIN_LENGTH = 64;

/** What the user hands to the service. Contains no personal data. */
export interface StudentProof {
  version: 1;
  /** DKIM key size; selects the circuit. Cross-checked against the registry on verify. */
  keyBits: KeyBits;
  proof: string; // base64
  publicInputs: string[];
}

export interface VerifiedStudent {
  valid: boolean;
  reason?: string;
  domain?: string;
  university?: string;
  keyBits?: KeyBits;
  /** Stable per (student, scope). Store this instead of an email to block duplicate sign-ups. */
  nullifier?: string;
}

const CIRCUITS: Record<KeyBits, CompiledCircuit> = { 1024: c1024 as CompiledCircuit, 2048: c2048 as CompiledCircuit };
const vk = (bits: KeyBits) =>
  new Uint8Array(readFileSync(new URL(`../circuit/zero_student_${bits}.vk`, import.meta.url)));
const VKS: Record<KeyBits, Uint8Array> = { 1024: vk(1024), 2048: vk(2048) };

const backends = new Map<KeyBits, UltraHonkBackend>();
let verifier: BarretenbergVerifier | undefined;

function getBackend(bits: KeyBits) {
  let b = backends.get(bits);
  if (!b) backends.set(bits, (b = new UltraHonkBackend(CIRCUITS[bits].bytecode, { threads: 4 })));
  return b;
}

/**
 * Client side: turn a .eml sent from a university account into a zero-knowledge proof.
 * The email address, name and message never leave the device.
 */
export async function proveStudent(
  rawEmail: string | Buffer,
  opts: { scope: string; resolver?: Resolver },
): Promise<StudentProof> {
  const { inputs, keyBits } = await prepareStudentInputs(rawEmail, opts.scope, opts.resolver);
  const { witness } = await new Noir(CIRCUITS[keyBits]).execute(inputs as any);
  const { proof, publicInputs } = await getBackend(keyBits).generateProof(witness);
  return { version: 1, keyBits, proof: Buffer.from(proof).toString("base64"), publicInputs };
}

/**
 * Server side: verify a proof for your service.
 * Checks the SNARK, that it was made for *your* scope, and that the DKIM key belongs to a registered university.
 * Pass `minKeyBits: 2048` for high-assurance flows that should not accept 1024-bit DKIM keys.
 */
export async function verifyStudent(
  p: StudentProof,
  opts: { scope: string; registry: Registry; minKeyBits?: KeyBits },
): Promise<VerifiedStudent> {
  if (p.keyBits !== 1024 && p.keyBits !== 2048) return { valid: false, reason: "Unknown key size" };
  if (opts.minKeyBits && p.keyBits < opts.minKeyBits) {
    return { valid: false, reason: `DKIM key size ${p.keyBits} below required ${opts.minKeyBits}` };
  }

  const out = decodePublicInputs(p.publicInputs);
  if (BigInt(out.scope) !== BigInt(scopeToField(opts.scope))) {
    return { valid: false, reason: "Proof was generated for a different service (scope mismatch)" };
  }
  const uni = findUniversity(opts.registry, out.domain, p.keyBits, out.modulusHash, out.redcHash);
  if (!uni) return { valid: false, reason: `DKIM key not registered for ${out.domain}`, domain: out.domain };

  verifier ??= new BarretenbergVerifier({ threads: 1 });
  const ok = await verifier
    .verifyUltraHonkProof(
      { proof: new Uint8Array(Buffer.from(p.proof, "base64")), publicInputs: p.publicInputs },
      VKS[p.keyBits],
    )
    .catch(() => false);
  if (!ok) return { valid: false, reason: "Invalid proof" };

  return { valid: true, domain: out.domain, university: uni.name, keyBits: p.keyBits, nullifier: out.nullifier };
}

/** Layout: scope | modulusHash, redcHash | domain.storage[64], domain.len | nullifier */
export function decodePublicInputs(pi: string[]) {
  const expected = 1 + 2 + MAX_DOMAIN_LENGTH + 1 + 1;
  if (pi.length !== expected) throw new Error(`Expected ${expected} public inputs, got ${pi.length}`);
  const len = Number(BigInt(pi[3 + MAX_DOMAIN_LENGTH]));
  if (len > MAX_DOMAIN_LENGTH) throw new Error("Bad domain length");
  const domain = String.fromCharCode(...pi.slice(3, 3 + len).map((x) => Number(BigInt(x))));
  return {
    scope: pi[0],
    modulusHash: pi[1],
    redcHash: pi[2],
    domain,
    nullifier: toHex(pi[expected - 1]),
  };
}

export async function destroy() {
  await Promise.all([...backends.values()].map((b) => b.destroy()).concat(verifier ? [verifier.destroy()] : []));
  backends.clear();
  verifier = undefined;
}
