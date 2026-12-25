import { EnrollmentLog, type Category, type RegistrySet, type Registry, type ZeroProof } from "../../sdk/src/index.js";

/**
 * The enrollment log as the browser sees it:
 *  - deployed: reads (public leaves, roots) straight from Supabase, writes through /api/enroll,
 *    which verifies the email proof before anything is stored
 *  - local dev: examples/enrollment-server.ts
 *  - offline: an in-page stand-in
 */
export interface LogClient {
  kind: "supabase" | "server" | "in-page";
  remote: boolean;
  enroll(proof: ZeroProof, commitment: string): Promise<{ ok: boolean; reason?: string }>;
  leaves(category: Category): Promise<string[]>;
  roots(): Promise<Record<string, Category>>;
}

const env = (import.meta as any).env ?? {};
const SUPABASE_URL: string | undefined = env.VITE_SUPABASE_URL;
const SUPABASE_KEY: string | undefined = env.VITE_SUPABASE_KEY;
export const ENROLL_URL = new URLSearchParams(location.search).get("enroll") ?? "http://localhost:8788";

async function postJson(url: string, body: unknown) {
  const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const out = await r.json().catch(() => ({}));
  return r.ok ? { ok: true } : { ok: false, reason: out.error ?? `HTTP ${r.status}` };
}

function supabaseLog(url: string, key: string): LogClient {
  const get = async (path: string) => {
    const r = await fetch(`${url}/rest/v1/${path}`, { headers: { apikey: key, authorization: `Bearer ${key}` } });
    if (!r.ok) throw new Error(`enrollment log: HTTP ${r.status}`);
    return r.json();
  };
  return {
    kind: "supabase",
    remote: true,
    enroll: (proof, commitment) => postJson("/api/enroll", { proof, commitment }),
    // the whole public list, so our own position is never revealed to anyone
    leaves: async (c) =>
      ((await get(`enrollments?category=eq.${encodeURIComponent(c)}&select=idx,leaf,active&order=idx`)) as { leaf: string; active: boolean }[])
        .map((x) => (x.active ? x.leaf : "0x0")),
    roots: async () =>
      Object.fromEntries(((await get("roots?select=root,category&order=id.desc&limit=64")) as { root: string; category: string }[]).map((x) => [x.root, x.category])),
  };
}

export async function connectLog(sets: () => Promise<RegistrySet[]>, registry: Registry): Promise<LogClient> {
  const fixtures = new URLSearchParams(location.search).has("fixtures");
  if (SUPABASE_URL && SUPABASE_KEY && !fixtures) return supabaseLog(SUPABASE_URL, SUPABASE_KEY);
  try {
    const res = await fetch(`${ENROLL_URL}/roots`, { signal: AbortSignal.timeout(1500) });
    if (res.ok) {
      return {
        kind: "server",
        remote: true,
        enroll: (proof, commitment) => postJson(`${ENROLL_URL}/enroll`, { proof, commitment }),
        leaves: async (c) => (await (await fetch(`${ENROLL_URL}/members/${encodeURIComponent(c)}`)).json()).leaves,
        roots: async () => (await (await fetch(`${ENROLL_URL}/roots`)).json()).roots,
      };
    }
  } catch {}
  const log = new EnrollmentLog(await sets(), registry);
  return {
    kind: "in-page",
    remote: false,
    enroll: async (p, c) => log.enroll(p, c),
    leaves: async (c) => log.leaves(c),
    roots: async () => log.acceptedRoots(),
  };
}
