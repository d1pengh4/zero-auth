import { sha256 } from "@noble/hashes/sha2.js";

/**
 * Map a service identifier (e.g. "campus-market.kr") to a field element.
 * Truncated to 31 bytes so it always fits in the BN254 scalar field.
 */
export function scopeToField(scope: string): string {
  if (!scope) throw new Error("scope is required");
  const digest = sha256(new TextEncoder().encode(`zero:scope:${scope}`));
  return "0x" + Array.from(digest.subarray(0, 31), (b) => b.toString(16).padStart(2, "0")).join("");
}
