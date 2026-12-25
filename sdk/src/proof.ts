import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { UltraHonkBackend, BarretenbergVerifier } from "@aztec/bb.js";
import c1024 from "../circuit/zero_email_1024.json" with { type: "json" };
import c2048 from "../circuit/zero_email_2048.json" with { type: "json" };
import c1024L from "../circuit/zero_email_1024_large.json" with { type: "json" };
import c2048L from "../circuit/zero_email_2048_large.json" with { type: "json" };
import vks from "../circuit/vks.json" with { type: "json" };
import { prepareEmailInputs, type KeyBits, type PrepareOptions } from "./inputs.js";
import { crsPath } from "./env.js";
import { scopeToField } from "./scope.js";
import { destroyHasher, toHex, type Category, type Registry, type RegistrySet } from "./registry.js";

const MAX_DOMAIN_LENGTH = 64;

/** What the user hands to the service. Contains no personal data. */
export interface ZeroProof {
  version: 2;
  /** DKIM key size; selects the circuit (also bound inside the registry leaf) */
  keyBits: KeyBits;
  /** Proven with the large-header circuit (same statement, longer signed header allowed) */
  large?: boolean;
  proof: string; // base64
  publicInputs: string[];
}

export interface VerifyOptions {
  scope: string;
  /** Registry sets this service accepts, e.g. only Korean universities */
  accept: RegistrySet[];
  /** Require a mail signed within the last N days (proves the account is currently active) */
  maxAgeDays?: number;
  /** Session nonce you issued for this sign-up; rejects proofs made for any other session */
  challenge?: string;
  /** Internal: expected raw challenge field (ZERO Pass enrollment) */
  challengeField?: string;
  /** Accept anonymous-mode proofs (unlinkable pseudonyms; one member may hold several). Default false. */
  allowAnonymous?: boolean;
  /** Require the prover to disclose the organization */
  requireDomain?: boolean;
  /** Reject 1024-bit DKIM keys for high-assurance flows */
  minKeyBits?: KeyBits;
  /** Registry, to map a disclosed domain to an organization name */
  registry?: Registry;
  /** Clock override for tests (unix seconds) */
  now?: number;
}

export interface VerifiedClaim {
  valid: boolean;
  reason?: string;
  /** Which set the prover belongs to, e.g. "university" */
  category?: Category;
  /** Present only if the prover chose to disclose it */
  domain?: string;
  organization?: string;
  /** Unix time the mail is proven to be no older than (0 = not proven) */
  freshSince?: number;
  keyBits?: KeyBits;
  /** unique: one per person per service. anonymous: a pseudonym, not duplicate-proof */
  mode?: "unique" | "anonymous";
  /** Stable per (person, scope) in unique mode. Store this instead of an email to block duplicate sign-ups. */
  nullifier?: string;
}

type CircuitId = "1024" | "2048" | "1024-large" | "2048-large";
const circuitId = (bits: KeyBits, large?: boolean) => `${bits}${large ? "-large" : ""}` as CircuitId;
const CIRCUITS: Record<CircuitId, CompiledCircuit> = {
  "1024": c1024 as CompiledCircuit,
  "2048": c2048 as CompiledCircuit,
  "1024-large": c1024L as CompiledCircuit,
  "2048-large": c2048L as CompiledCircuit,
};
const VKS = Object.fromEntries(
  Object.entries(vks).map(([id, b64]) => [id, new Uint8Array(Buffer.from(b64 as string, "base64"))]),
) as Record<CircuitId, Uint8Array>;

const backends = new Map<CircuitId, UltraHonkBackend>();
let verifier: BarretenbergVerifier | undefined;

function getBackend(id: CircuitId, threads?: number) {
  let b = backends.get(id);
  if (!b) backends.set(id, (b = new UltraHonkBackend(CIRCUITS[id].bytecode, { threads: threads ?? 4 })));
  return b;
}

/**
 * Warm up the prover (WASM, SRS, circuit) in the background, e.g. on page load or while the user
 * picks their .eml. Removes the one-time setup cost (~8s) from the first proof.
 */
export async function preload(opts: { keyBits?: KeyBits[]; threads?: number } = {}) {
  // the standard circuits cover almost every mail; the large ones load on demand
  await Promise.all((opts.keyBits ?? [1024, 2048]).map((bits) => getBackend(circuitId(bits as KeyBits), opts.threads).getVerificationKey()));
}

/**
 * Client side: turn a .eml sent from an organization account into a zero-knowledge proof.
 * The email address, name and message never leave the device.
 */
export async function prove(
  rawEmail: string | Uint8Array,
  opts: PrepareOptions & { threads?: number; onStep?: (step: "dkim" | "witness" | "proof") => void },
): Promise<ZeroProof> {
  opts.onStep?.("dkim");
  const { inputs, keyBits, large } = await prepareEmailInputs(rawEmail, opts);
  const id = circuitId(keyBits, large);
  opts.onStep?.("witness");
  const { witness } = await new Noir(CIRCUITS[id]).execute(inputs as any);
  opts.onStep?.("proof");
  const { proof, publicInputs } = await getBackend(id, opts.threads).generateProof(witness);
  return { version: 2, keyBits, ...(large ? { large } : {}), proof: Buffer.from(proof).toString("base64"), publicInputs };
}

/**
 * Server side: verify a proof for your service. No network calls, ~20ms.
 * Checks the policy (scope, accepted sets, freshness, disclosure, key size) and then the SNARK.
 */
export async function verify(p: ZeroProof, opts: VerifyOptions): Promise<VerifiedClaim> {
  if (p.version !== 2 || (p.keyBits !== 1024 && p.keyBits !== 2048)) return { valid: false, reason: "Unsupported proof" };
  if (opts.minKeyBits && p.keyBits < opts.minKeyBits) {
    return { valid: false, reason: `DKIM key size ${p.keyBits} below required ${opts.minKeyBits}` };
  }

  let out: ReturnType<typeof decodePublicInputs>;
  try {
    out = decodePublicInputs(p.publicInputs);
  } catch (e) {
    return { valid: false, reason: (e as Error).message };
  }
  if (BigInt(out.scope) !== BigInt(scopeToField(opts.scope))) {
    return { valid: false, reason: "Proof was generated for a different service (scope mismatch)" };
  }
  if (out.anonymous && !opts.allowAnonymous) {
    return { valid: false, reason: "This service requires unique (duplicate-proof) membership, not an anonymous pseudonym" };
  }
  const expectedChallenge = opts.challengeField !== undefined
    ? BigInt(opts.challengeField)
    : opts.challenge ? BigInt(scopeToField(`challenge:${opts.challenge}`)) : 0n;
  if (BigInt(out.challenge) !== expectedChallenge) {
    return { valid: false, reason: "Proof was generated for a different session (challenge mismatch)" };
  }
  const set = opts.accept.find((s) => BigInt(s.root) === BigInt(out.registryRoot));
  if (!set) return { valid: false, reason: "Organization set not accepted by this service" };
  if (opts.requireDomain && !out.revealDomain) return { valid: false, reason: "This service requires disclosing the organization" };
  if (opts.maxAgeDays) {
    const now = opts.now ?? Math.floor(Date.now() / 1000);
    if (out.minTimestamp < now - opts.maxAgeDays * 86400) {
      return { valid: false, reason: `Email must be signed within the last ${opts.maxAgeDays} days` };
    }
  }

  verifier ??= new BarretenbergVerifier({ threads: 1, crsPath: crsPath() });
  const ok = await verifier
    .verifyUltraHonkProof({ proof: new Uint8Array(Buffer.from(p.proof, "base64")), publicInputs: p.publicInputs }, VKS[circuitId(p.keyBits, p.large)])
    .catch(() => false);
  if (!ok) return { valid: false, reason: "Invalid proof" };

  const domain = out.revealDomain ? out.domain : undefined;
  return {
    valid: true,
    category: set.category,
    domain,
    organization: domain ? opts.registry?.find((o) => o.domain === domain)?.name : undefined,
    freshSince: out.minTimestamp,
    keyBits: p.keyBits,
    mode: out.anonymous ? "anonymous" : "unique",
    nullifier: out.nullifier,
  };
}

/** Layout: scope, reveal_domain, min_timestamp, challenge, anonymous | root | domain.storage[64], domain.len | nullifier */
export function decodePublicInputs(pi: string[]) {
  const expected = 5 + 1 + MAX_DOMAIN_LENGTH + 1 + 1;
  if (pi.length !== expected) throw new Error(`Expected ${expected} public inputs, got ${pi.length}`);
  const n = (x: string) => Number(BigInt(x));
  const len = n(pi[6 + MAX_DOMAIN_LENGTH]);
  if (len > MAX_DOMAIN_LENGTH) throw new Error("Bad domain length");
  return {
    scope: pi[0],
    revealDomain: BigInt(pi[1]) === 1n,
    minTimestamp: n(pi[2]),
    challenge: pi[3],
    anonymous: BigInt(pi[4]) === 1n,
    registryRoot: pi[5],
    domain: String.fromCharCode(...pi.slice(6, 6 + len).map(n)),
    nullifier: toHex(pi[expected - 1]),
  };
}

export async function destroy() {
  await Promise.all([...backends.values()].map((b) => b.destroy()).concat(verifier ? [verifier.destroy()] : [], [destroyHasher()]));
  backends.clear();
  verifier = undefined;
}
