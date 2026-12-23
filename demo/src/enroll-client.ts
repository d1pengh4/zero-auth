import { EnrollmentLog, type Category, type RegistrySet, type Registry, type ZeroProof } from "../../sdk/src/index.js";

/** The enrollment log as the browser sees it: the public server, or an in-page stand-in for offline demos. */
export interface LogClient {
  remote: boolean;
  enroll(proof: ZeroProof, commitment: string): Promise<{ ok: boolean; reason?: string }>;
  leaves(category: Category): Promise<string[]>;
  roots(): Promise<Record<string, Category>>;
}

export const ENROLL_URL = new URLSearchParams(location.search).get("enroll") ?? "http://localhost:8788";

export async function connectLog(sets: () => Promise<RegistrySet[]>, registry: Registry): Promise<LogClient> {
  try {
    const res = await fetch(`${ENROLL_URL}/roots`, { signal: AbortSignal.timeout(1500) });
    if (res.ok) {
      return {
        remote: true,
        async enroll(proof, commitment) {
          const r = await fetch(`${ENROLL_URL}/enroll`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ proof, commitment }) });
          const body = await r.json();
          return r.ok ? { ok: true } : { ok: false, reason: body.error };
        },
        // the whole public list, so our own position is never revealed to the log
        leaves: async (c) => (await (await fetch(`${ENROLL_URL}/members/${encodeURIComponent(c)}`)).json()).leaves,
        roots: async () => (await (await fetch(`${ENROLL_URL}/roots`)).json()).roots,
      };
    }
  } catch {}
  const log = new EnrollmentLog(await sets(), registry);
  return {
    remote: false,
    enroll: async (p, c) => log.enroll(p, c),
    leaves: async (c) => log.leaves(c),
    roots: async () => log.acceptedRoots(),
  };
}
