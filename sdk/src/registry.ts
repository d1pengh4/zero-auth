import * as NoirBignum from "@mach-34/noir-bignum-paramgen";
import { Barretenberg, Fr } from "@aztec/bb.js";
import forge from "node-forge";

export const REGISTRY_DEPTH = 10;

/** Organization categories. A registry *set* is all keys of one category. */
export type Category = "university" | "company" | "public" | "hospital" | (string & {});

export interface RegistryKey {
  selector: string;
  bits: 1024 | 2048;
  /** Poseidon2 of the RSA modulus limbs, matching the circuit */
  keyHash: string;
  /** ISO dates the key was first / last observed in DNS (agreed by independent resolvers) */
  firstSeen?: string;
  lastSeen?: string;
  /** ISO date an empty p= (revocation) was observed; revoked keys never enter a set */
  revoked?: string;
}

export interface Organization {
  domain: string;
  name: string;
  category: Category;
  keys: RegistryKey[];
  /**
   * Set after testing with real mail that the mail server refuses to send as another user's address.
   * Without it, a member may be able to mint extra identities at the same domain.
   */
  senderEnforced?: boolean;
}

/** Keys not seen in DNS for this long drop out of sets (covers mail signed shortly before a rotation). */
export const KEY_GRACE_DAYS = 400;

export function isActiveKey(k: RegistryKey, asOf = new Date()) {
  if (k.revoked) return false;
  if (!k.lastSeen) return true;
  return asOf.getTime() - Date.parse(k.lastSeen) <= KEY_GRACE_DAYS * 86400_000;
}

export type Registry = Organization[];

/** A Merkle tree over (key, domain, bits) leaves of one category. Its root is what proofs commit to. */
export interface RegistrySet {
  category: Category;
  root: string;
  leaves: { domain: string; bits: number; keyHash: string; leaf: string }[];
  layers: string[][];
}

let bbP: Promise<Barretenberg> | undefined;
/** Poseidon2 (bb native), identical to std::hash::poseidon2::Poseidon2::hash in the circuit. */
export async function poseidon2(inputs: bigint[]): Promise<bigint> {
  const bb = await (bbP ??= Barretenberg.new({ threads: 1 }));
  const out = await bb.poseidon2Hash(inputs.map((x) => new Fr(x)));
  return BigInt(out.toString());
}

export async function destroyHasher() {
  const bb = await bbP;
  bbP = undefined;
  await bb?.destroy();
}

/** Hash of an RSA DKIM key as committed in registry leaves. */
export async function hashDkimKey(pem: string): Promise<{ bits: 1024 | 2048; keyHash: string }> {
  const n = BigInt(forge.pki.publicKeyFromPem(pem).n.toString());
  const bits = n.toString(2).length;
  if (bits !== 1024 && bits !== 2048) throw new Error(`Unsupported key size ${bits}`);
  const limbs = NoirBignum.bnToLimbStrArray(n, bits).map(BigInt);
  return { bits, keyHash: toHex(await poseidon2(limbs)) };
}

/** Fixed-width packing of the zero-padded domain into 3 x 31-byte limbs (mirrors the circuit). */
export function domainLimbs(domain: string): bigint[] {
  const bytes = new TextEncoder().encode(domain.toLowerCase());
  if (bytes.length > 64) throw new Error("Domain too long");
  const limbs = [0n, 0n, 0n];
  for (let i = 0; i < 93; i++) limbs[Math.floor(i / 31)] = limbs[Math.floor(i / 31)] * 256n + BigInt(bytes[i] ?? 0);
  return limbs;
}

export async function leafHash(domain: string, key: Pick<RegistryKey, "bits" | "keyHash">) {
  return poseidon2([BigInt(key.keyHash), ...domainLimbs(domain), BigInt(key.bits)]);
}

export async function buildSet(registry: Registry, category: Category, asOf = new Date()): Promise<RegistrySet> {
  const leaves = [];
  for (const org of registry.filter((o) => o.category === category)) {
    for (const k of org.keys.filter((k) => isActiveKey(k, asOf))) {
      leaves.push({ domain: org.domain, bits: k.bits, keyHash: k.keyHash, leaf: toHex(await leafHash(org.domain, k)) });
    }
  }
  if (leaves.length > 2 ** REGISTRY_DEPTH) throw new Error(`Set ${category} exceeds ${2 ** REGISTRY_DEPTH} leaves`);

  let layer = leaves.map((l) => BigInt(l.leaf));
  const layers: string[][] = [layer.map(toHex)];
  for (let d = 0; d < REGISTRY_DEPTH; d++) {
    const next: bigint[] = [];
    const width = Math.max(1, Math.ceil(layer.length / 2));
    for (let i = 0; i < width; i++) next.push(await poseidon2([layer[2 * i] ?? 0n, layer[2 * i + 1] ?? 0n]));
    layer = next;
    layers.push(layer.map(toHex));
  }
  return { category, root: layers[REGISTRY_DEPTH][0], leaves, layers };
}

/** Merkle path for (domain, key) inside a set, or undefined if the key is not registered there. */
export function membership(set: RegistrySet, domain: string, bits: number, keyHash: string) {
  const index = set.leaves.findIndex(
    (l) => l.domain === domain.toLowerCase() && l.bits === bits && BigInt(l.keyHash) === BigInt(keyHash),
  );
  if (index < 0) return undefined;
  const path: string[] = [];
  let i = index;
  for (let d = 0; d < REGISTRY_DEPTH; d++) {
    path.push(set.layers[d][i ^ 1] ?? toHex(0n));
    i >>= 1;
  }
  return { index, path };
}

export function toHex(x: bigint | string): string {
  return "0x" + BigInt(x).toString(16).padStart(64, "0");
}
