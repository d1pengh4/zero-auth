/**
 * Where bb.js caches its structured reference string. Defaults to ~/.bb-crs; serverless runtimes only
 * allow writes under /tmp, so set BB_CRS_PATH there.
 */
export function crsPath(): string | undefined {
  return typeof process !== "undefined" ? process.env?.BB_CRS_PATH : undefined;
}

/** base64 -> bytes without Buffer, so module evaluation works before any Node polyfill is installed */
export function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
