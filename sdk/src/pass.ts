/**
 * ZERO Pass: prove once with the email (~20s), then sign in anywhere with a ~1s proof.
 *
 *   1. enroll():      heavy email proof binding a commitment to the user's device secret
 *   2. EnrollmentLog: verifies it, keeps one active credential per person, appends a member leaf
 *   3. provePass():   light proof of "I hold a member of this tree", per service
 *   4. verifyPass():  service-side check
 *
 * The per-service nullifier is Poseidon2(secret, scope): duplicate-proof per person (one enrollment
 * per address) yet not recomputable from an address list, unlike the email circuit's nullifier.
 */
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { UltraHonkBackend, BarretenbergVerifier } from "@aztec/bb.js";
import passCircuit from "../circuit/zero_pass.json" with { type: "json" };
import vks from "../circuit/vks.json" with { type: "json" };
import { prove, verify, decodePublicInputs, type ZeroProof } from "./proof.js";
import { newDeviceSecret, type PrepareOptions } from "./inputs.js";
import { domainLimbs, poseidon2, toHex, type Category, type Registry, type RegistrySet } from "./registry.js";
import { crsPath } from "./env.js";
import { scopeToField } from "./scope.js";

export const MEMBER_DEPTH = 20;
const MAX_DOMAIN_LENGTH = 64;
export const ENROLL_SCOPE = "zero:enroll";

/** What the user keeps on their device after enrolling. The secret never leaves it. */
export interface ZeroPass {
  version: 1;
  secret: string;
  category: Category;
  /** disclosed at enrollment, or "" if the user enrolled with the organization hidden */
  domain: string;
  signedAt: number;
}

export interface PassProof {
  version: 1;
  proof: string; // base64
  publicInputs: string[];
}

// ---------------------------------------------------------------- member tree

let zeros: bigint[] | undefined;
async function zeroHashes() {
  if (!zeros) {
    zeros = [0n];
    for (let i = 0; i < MEMBER_DEPTH; i++) zeros.push(await poseidon2([zeros[i], zeros[i]]));
  }
  return zeros;
}

/** Sparse incremental Merkle tree (depth 20, Poseidon2), identical to the Pass circuit's hashing. */
export class MemberTree {
  private levels: Map<number, bigint>[] = Array.from({ length: MEMBER_DEPTH + 1 }, () => new Map());
  size = 0;

  static async fromLeaves(leaves: (string | bigint)[]) {
    const t = new MemberTree();
    for (const l of leaves) await t.append(BigInt(l));
    return t;
  }

  async root() {
    const z = await zeroHashes();
    return toHex(this.levels[MEMBER_DEPTH].get(0) ?? z[MEMBER_DEPTH]);
  }

  async append(leaf: bigint) {
    await this.set(this.size, leaf);
    return this.size++;
  }

  async set(index: number, leaf: bigint) {
    const z = await zeroHashes();
    this.levels[0].set(index, leaf);
    let i = index;
    for (let d = 0; d < MEMBER_DEPTH; d++) {
      const left = this.levels[d].get(i & ~1) ?? z[d];
      const right = this.levels[d].get(i | 1) ?? z[d];
      i >>= 1;
      this.levels[d + 1].set(i, await poseidon2([left, right]));
    }
  }

  leaf(index: number) {
    return this.levels[0].get(index) ?? 0n;
  }

  async path(index: number) {
    const z = await zeroHashes();
    const path: string[] = [];
    let i = index;
    for (let d = 0; d < MEMBER_DEPTH; d++) {
      path.push(toHex(this.levels[d].get(i ^ 1) ?? z[d]));
      i >>= 1;
    }
    return path;
  }

  /** Public leaves, for clients that rebuild the tree locally (never ask the log for your own path). */
  leaves() {
    return Array.from({ length: this.size }, (_, i) => toHex(this.leaf(i)));
  }
}

export async function passCommitment(secret: string) {
  return toHex(await poseidon2([BigInt(secret)]));
}

export async function passLeaf(commitment: string, domain: string, signedAt: number) {
  return poseidon2([BigInt(commitment), ...domainLimbs(domain), BigInt(signedAt)]);
}

// ---------------------------------------------------------------- client

/**
 * Enroll with an organization email (the one heavy proof). Returns the proof to send to the
 * enrollment log and the Pass to keep on the device.
 */
export async function enroll(
  rawEmail: string | Uint8Array,
  opts: Omit<PrepareOptions, "scope" | "challenge" | "challengeField" | "anonymousSecret" | "minTimestamp"> & { threads?: number },
): Promise<{ proof: ZeroProof; commitment: string; pass: ZeroPass }> {
  const secret = newDeviceSecret();
  const commitment = await passCommitment(secret);
  const { inspectEmail } = await import("./inputs.js");
  const inspection = opts.inspection ?? (await inspectEmail(rawEmail, { resolver: opts.resolver }));
  // claim the signer's exact timestamp so the log can record it in the leaf
  const proof = await prove(rawEmail, {
    ...opts, inspection, scope: ENROLL_SCOPE, challengeField: commitment, minTimestamp: inspection.signedAt ?? 0,
  });
  const out = decodePublicInputs(proof.publicInputs);
  return {
    proof,
    commitment,
    pass: { version: 1, secret, category: opts.set.category, domain: out.revealDomain ? out.domain : "", signedAt: out.minTimestamp },
  };
}

let passBackend: UltraHonkBackend | undefined;
let passVerifier: BarretenbergVerifier | undefined;
const PASS_VK = new Uint8Array(Buffer.from((vks as Record<string, string>).pass, "base64"));

/** Sign in to a service with the stored Pass (~1s). `leaves` is the category's public member list. */
export async function provePass(
  pass: ZeroPass,
  opts: { scope: string; challenge?: string; leaves: string[]; revealDomain?: boolean; minTimestamp?: number; threads?: number },
): Promise<PassProof> {
  const commitment = await passCommitment(pass.secret);
  const leaf = await passLeaf(commitment, pass.domain, pass.signedAt);
  const index = opts.leaves.findIndex((l) => BigInt(l) === leaf);
  if (index < 0) throw new Error("This Pass is not in the member list (not enrolled yet, or replaced by a newer enrollment)");
  const tree = await MemberTree.fromLeaves(opts.leaves);

  const bytes = new TextEncoder().encode(pass.domain);
  const minTimestamp = opts.minTimestamp ?? 0;
  if (minTimestamp > pass.signedAt) throw new Error("Pass is older than required; enroll again with a recent email");
  const { witness } = await new Noir(passCircuit as CompiledCircuit).execute({
    secret: pass.secret,
    domain: { storage: Array.from({ length: MAX_DOMAIN_LENGTH }, (_, i) => String(bytes[i] ?? 0)), len: String(bytes.length) },
    signed_at: String(pass.signedAt),
    member_path: await tree.path(index),
    member_index: String(index),
    scope: scopeToField(opts.scope),
    challenge: opts.challenge ? scopeToField(`challenge:${opts.challenge}`) : "0",
    reveal_domain: opts.revealDomain ?? !!pass.domain,
    min_timestamp: String(minTimestamp),
  } as any);
  passBackend ??= new UltraHonkBackend((passCircuit as CompiledCircuit).bytecode, { threads: opts.threads ?? 4 });
  const { proof, publicInputs } = await passBackend.generateProof(witness);
  return { version: 1, proof: Buffer.from(proof).toString("base64"), publicInputs };
}

/** Layout: scope, challenge, reveal_domain, min_timestamp | root | domain.storage[64], domain.len | nullifier */
export function decodePassInputs(pi: string[]) {
  const expected = 4 + 1 + MAX_DOMAIN_LENGTH + 1 + 1;
  if (pi.length !== expected) throw new Error(`Expected ${expected} public inputs, got ${pi.length}`);
  const n = (x: string) => Number(BigInt(x));
  const len = n(pi[5 + MAX_DOMAIN_LENGTH]);
  if (len > MAX_DOMAIN_LENGTH) throw new Error("Bad domain length");
  return {
    scope: pi[0],
    challenge: pi[1],
    revealDomain: BigInt(pi[2]) === 1n,
    minTimestamp: n(pi[3]),
    root: toHex(pi[4]),
    domain: String.fromCharCode(...pi.slice(5, 5 + len).map(n)),
    nullifier: toHex(pi[expected - 1]),
  };
}

// ---------------------------------------------------------------- service

/**
 * Verify a Pass proof. `roots` maps recent member-tree roots to their category (from the enrollment
 * log); accept a window of recent roots so proofs made just before a new enrollment still verify.
 */
export async function verifyPass(
  p: PassProof,
  opts: { scope: string; challenge?: string; roots: Record<string, Category>; accept?: Category[]; maxAgeDays?: number; requireDomain?: boolean; now?: number },
) {
  let out: ReturnType<typeof decodePassInputs>;
  try {
    out = decodePassInputs(p.publicInputs);
  } catch (e) {
    return { valid: false as const, reason: (e as Error).message };
  }
  if (BigInt(out.scope) !== BigInt(scopeToField(opts.scope))) return { valid: false as const, reason: "scope mismatch" };
  const expected = opts.challenge ? BigInt(scopeToField(`challenge:${opts.challenge}`)) : 0n;
  if (BigInt(out.challenge) !== expected) return { valid: false as const, reason: "challenge mismatch" };
  const category = Object.entries(opts.roots).find(([r]) => BigInt(r) === BigInt(out.root))?.[1];
  if (!category) return { valid: false as const, reason: "Unknown or expired member tree root" };
  if (opts.accept && !opts.accept.includes(category)) return { valid: false as const, reason: `Category ${category} not accepted` };
  if (opts.requireDomain && !out.revealDomain) return { valid: false as const, reason: "Organization must be disclosed" };
  if (opts.maxAgeDays) {
    const now = opts.now ?? Math.floor(Date.now() / 1000);
    if (out.minTimestamp < now - opts.maxAgeDays * 86400) return { valid: false as const, reason: `Must be fresher than ${opts.maxAgeDays} days` };
  }
  passVerifier ??= new BarretenbergVerifier({ threads: 1, crsPath: crsPath() });
  const ok = await passVerifier
    .verifyUltraHonkProof({ proof: new Uint8Array(Buffer.from(p.proof, "base64")), publicInputs: p.publicInputs }, PASS_VK)
    .catch(() => false);
  if (!ok) return { valid: false as const, reason: "Invalid proof" };
  return {
    valid: true as const,
    category,
    domain: out.revealDomain && out.domain ? out.domain : undefined,
    freshSince: out.minTimestamp,
    nullifier: out.nullifier,
  };
}

// ---------------------------------------------------------------- enrollment log

export interface EnrollmentEntry {
  index: number;
  commitment: string;
  domain: string;
  signedAt: number;
  /** address-derived; public, so anyone can audit "one active credential per person" */
  enrollNullifier: string;
  /** ms since epoch, for the rotation cooldown */
  enrolledAt: number;
  /** the heavy proof, published so the whole log can be re-verified by anyone */
  proof: ZeroProof;
}

/**
 * Append-only enrollment log, one member tree per category. Publishing entries (proof included)
 * lets anyone re-verify every leaf, so the operator cannot add members without a valid email proof.
 */
export class EnrollmentLog {
  trees = new Map<Category, MemberTree>();
  entries = new Map<Category, EnrollmentEntry[]>();
  /** recent roots -> category, newest last */
  roots: [string, Category][] = [];

  /**
   * @param rotationCooldownDays a re-enrollment (new device) replaces the old credential, which also
   *   changes the person's per-service nullifiers; the cooldown bounds how often that can be used to
   *   open a fresh account at a service. Services needing strict one-account-per-person should use
   *   the email proof directly.
   */
  constructor(
    private sets: RegistrySet[],
    private registry?: Registry,
    private opts: { rootWindow?: number; rotationCooldownDays?: number; now?: () => number } = {},
  ) {}

  async enroll(proof: ZeroProof, commitment: string) {
    const r = await verify(proof, { scope: ENROLL_SCOPE, challengeField: commitment, accept: this.sets, registry: this.registry });
    if (!r.valid) return { ok: false as const, reason: r.reason };
    if (r.mode !== "unique") return { ok: false as const, reason: "Enrollment must use the unique (address-bound) nullifier" };
    const category = r.category!;
    const tree = this.trees.get(category) ?? new MemberTree();
    this.trees.set(category, tree);
    const list = this.entries.get(category) ?? [];
    this.entries.set(category, list);

    // one active credential per person: a re-enrollment (new device, lost secret) replaces the old leaf
    const now = this.opts.now?.() ?? Date.now();
    const previous = list.find((e) => e.enrollNullifier === r.nullifier && BigInt(tree.leaf(e.index)) !== 0n);
    if (previous) {
      const cooldown = (this.opts.rotationCooldownDays ?? 30) * 86400_000;
      if (now - previous.enrolledAt < cooldown) {
        return { ok: false as const, reason: "Already enrolled; re-enrollment is allowed once the cooldown has passed" };
      }
      await tree.set(previous.index, 0n);
    }

    const domain = r.domain ?? "";
    const leaf = await passLeaf(commitment, domain, r.freshSince ?? 0);
    const index = await tree.append(leaf);
    list.push({ index, commitment, domain, signedAt: r.freshSince ?? 0, enrollNullifier: r.nullifier!, enrolledAt: now, proof });

    this.roots.push([await tree.root(), category]);
    if (this.roots.length > (this.opts.rootWindow ?? 64)) this.roots.shift();
    return { ok: true as const, category, index, replaced: !!previous };
  }

  /** Roots a service should accept right now. */
  acceptedRoots(): Record<string, Category> {
    return Object.fromEntries(this.roots);
  }

  leaves(category: Category) {
    return this.trees.get(category)?.leaves() ?? [];
  }
}

export async function destroyPass() {
  await Promise.all([passBackend?.destroy(), passVerifier?.destroy()]);
  passBackend = undefined;
  passVerifier = undefined;
}
