/**
 * Where bb.js caches its structured reference string. Defaults to ~/.bb-crs; serverless runtimes only
 * allow writes under /tmp, so set BB_CRS_PATH there.
 */
export function crsPath(): string | undefined {
  return typeof process !== "undefined" ? process.env?.BB_CRS_PATH : undefined;
}
