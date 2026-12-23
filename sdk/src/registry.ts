import { hashRSAPublicKey } from "@zk-email/zkemail-nr";
import * as NoirBignum from "@mach-34/noir-bignum-paramgen";
import forge from "node-forge";

export interface RegistryKey {
  selector: string;
  bits: 1024 | 2048;
  modulusHash: string;
  redcHash: string;
  /** ISO date the key was observed in DNS */
  seen?: string;
}

export interface University {
  domain: string;
  name: string;
  keys: RegistryKey[];
}

export type Registry = University[];

/** Poseidon hashes of an RSA DKIM key, matching RSAPubkey::hash() in the circuit. */
export async function hashDkimKey(pem: string): Promise<{ bits: 1024 | 2048; modulusHash: string; redcHash: string }> {
  const n = BigInt(forge.pki.publicKeyFromPem(pem).n.toString());
  const bits = n.toString(2).length;
  if (bits !== 1024 && bits !== 2048) throw new Error(`Unsupported key size ${bits}`);
  const { modulusHash, redcHash } = await hashRSAPublicKey(
    NoirBignum.bnToLimbStrArray(n, bits).map(BigInt),
    NoirBignum.bnToRedcLimbStrArray(n, bits).map(BigInt),
  );
  return { bits, modulusHash: toHex(modulusHash), redcHash: toHex(redcHash) };
}

/** A key only counts if it was registered for this exact domain *and* proven with the circuit for its size. */
export function findUniversity(registry: Registry, domain: string, bits: number, modulusHash: string, redcHash: string) {
  const uni = registry.find((u) => u.domain === domain);
  if (!uni) return undefined;
  const key = uni.keys.find(
    (k) => k.bits === bits && eqField(k.modulusHash, modulusHash) && eqField(k.redcHash, redcHash),
  );
  return key ? uni : undefined;
}

export function toHex(x: bigint | string): string {
  return "0x" + BigInt(x).toString(16).padStart(64, "0");
}

function eqField(a: string, b: string) {
  return BigInt(a) === BigInt(b);
}
