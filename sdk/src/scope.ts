import { createHash } from "node:crypto";

/**
 * Map a service identifier (e.g. "campus-market.kr") to a field element.
 * Truncated to 31 bytes so it always fits in the BN254 scalar field.
 */
export function scopeToField(scope: string): string {
  if (!scope) throw new Error("scope is required");
  const digest = createHash("sha256").update(`zero:scope:${scope}`).digest();
  return "0x" + digest.subarray(0, 31).toString("hex");
}
