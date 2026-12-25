/**
 * ZERO Pass enrollment API (Vercel function). The only writer of the public enrollment log in Supabase:
 * it verifies the heavy email proof, enforces one active credential per person (30-day cooldown for a
 * new device), recomputes the member-tree root and stores the entry through enroll_member(), which
 * requires ZERO_API_SECRET. Reads (leaves, roots) go straight to Supabase from the browser.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import {
  buildSet, verify, passLeaf, MemberTree, ENROLL_SCOPE,
  type Registry, type RegistrySet, type ZeroProof,
} from "../sdk/dist/src/index.js";

const SUPABASE_URL = process.env.SUPABASE_URL!;
const SUPABASE_KEY = process.env.SUPABASE_PUBLISHABLE_KEY!;
const SECRET = process.env.ZERO_API_SECRET!;
const COOLDOWN_MS = 30 * 86400_000;

// ZERO_REGISTRY_FILE lets tests point at the fictional fixture organizations
const registry: Registry = JSON.parse(readFileSync(process.env.ZERO_REGISTRY_FILE ?? new URL("../registry/orgs.json", import.meta.url), "utf8"));
let setsP: Promise<RegistrySet[]> | undefined;
const sets = () => (setsP ??= Promise.all([...new Set(registry.map((o) => o.category))].map((c) => buildSet(registry, c))));

async function db(path: string, init: RequestInit = {}) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
    ...init,
    headers: { apikey: SUPABASE_KEY, authorization: `Bearer ${SUPABASE_KEY}`, "content-type": "application/json", ...init.headers },
  });
  const body = await res.json();
  if (!res.ok) throw new Error(body?.message ?? `supabase ${res.status}`);
  return body;
}

async function readBody(req: IncomingMessage, limit = 64 * 1024) {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    if ((size += c.length) > limit) throw new Error("body too large");
    chunks.push(c as Buffer);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function send(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
}

export default async function handler(req: IncomingMessage, res: ServerResponse) {
  if (req.method !== "POST") return send(res, 405, { error: "POST only" });
  try {
    const { proof, commitment } = (await readBody(req)) as { proof: ZeroProof; commitment: string };
    if (!/^0x[0-9a-f]{1,64}$/i.test(commitment ?? "")) return send(res, 400, { error: "bad commitment" });

    const r = await verify(proof, { scope: ENROLL_SCOPE, challengeField: commitment, accept: await sets(), registry });
    if (!r.valid) return send(res, 400, { error: r.reason });
    if (r.mode !== "unique") return send(res, 400, { error: "Enrollment must use the address-bound nullifier" });
    const category = r.category!;

    const rows: { idx: number; leaf: string; active: boolean; enroll_nullifier: string; enrolled_at: string }[] = await db(
      `enrollments?category=eq.${encodeURIComponent(category)}&select=idx,leaf,active,enroll_nullifier,enrolled_at&order=idx`,
    );
    const previous = rows.find((x) => x.active && x.enroll_nullifier === r.nullifier);
    if (previous && Date.now() - Date.parse(previous.enrolled_at) < COOLDOWN_MS) {
      return send(res, 409, { error: "Already enrolled; a new device can re-enroll after the 30-day cooldown" });
    }

    const tree = await MemberTree.fromLeaves(rows.map((x) => (x.active && x !== previous ? x.leaf : "0")));
    const leaf = await passLeaf(commitment, r.domain ?? "", r.freshSince ?? 0);
    const index = await tree.append(leaf);
    const stored = await db("rpc/enroll_member", {
      method: "POST",
      body: JSON.stringify({
        p_secret: SECRET, p_category: category, p_commitment: commitment, p_domain: r.domain ?? "",
        p_signed_at: r.freshSince ?? 0, p_enroll_nullifier: r.nullifier, p_leaf: "0x" + leaf.toString(16).padStart(64, "0"),
        p_proof: proof, p_root: await tree.root(), p_replaced_idx: previous?.idx ?? null,
      }),
    });
    if (stored !== index) return send(res, 409, { error: "Concurrent enrollment, please retry" });
    send(res, 201, { ok: true, category, index, replaced: !!previous });
  } catch (e) {
    send(res, 400, { error: (e as Error).message });
  }
}
