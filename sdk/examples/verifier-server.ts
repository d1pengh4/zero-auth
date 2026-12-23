/**
 * Minimal ZERO verifier service: what a website adds to accept "member of <set>" sign-ups.
 * Zero dependencies beyond the SDK (node:http). Stores only nullifiers, never personal data.
 *
 *   ZERO_REGISTRY=../registry/orgs.json npx tsx examples/verifier-server.ts
 *
 *   GET  /challenge          -> { challenge }            single-use, expires in 10 minutes
 *   POST /signup { proof, challenge } -> { member }      409 if this person already signed up
 */
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { buildSet, verify, type Registry, type RegistrySet, type ZeroProof } from "../src/index.js";

// ---- policy: the only part a service normally edits ----
const POLICY = {
  scope: process.env.ZERO_SCOPE ?? "campus-market.kr", // unique per service, domain-style
  accept: (process.env.ZERO_ACCEPT ?? "university").split(","), // registry categories
  maxAgeDays: process.env.ZERO_MAX_AGE ? Number(process.env.ZERO_MAX_AGE) : undefined,
  allowAnonymous: process.env.ZERO_ALLOW_ANON === "1",
  minKeyBits: undefined as 2048 | undefined,
};
const CHALLENGE_TTL_MS = 10 * 60_000;
const DB = process.env.ZERO_DB ?? "nullifiers.json";

const registry: Registry = JSON.parse(readFileSync(process.env.ZERO_REGISTRY ?? "../registry/orgs.json", "utf8"));
const sets: RegistrySet[] = await Promise.all(POLICY.accept.map((c) => buildSet(registry, c)));
const challenges = new Map<string, number>(); // challenge -> expiry
type Member = { category?: string; organization?: string; mode?: string; createdAt: string };
const members: Record<string, Member> = existsSync(DB) ? JSON.parse(readFileSync(DB, "utf8")) : {};

function json(res: import("node:http").ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
}

async function readBody(req: import("node:http").IncomingMessage, limit = 64 * 1024) {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw new Error("body too large");
    chunks.push(c);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

export const server = createServer(async (req, res) => {
  try {
    if (req.method === "GET" && req.url === "/challenge") {
      const challenge = randomUUID();
      challenges.set(challenge, Date.now() + CHALLENGE_TTL_MS);
      return json(res, 200, { challenge, scope: POLICY.scope, accept: POLICY.accept, maxAgeDays: POLICY.maxAgeDays });
    }

    if (req.method === "POST" && req.url === "/signup") {
      const { proof, challenge } = (await readBody(req)) as { proof: ZeroProof; challenge: string };
      // single use: consume the challenge before verifying so a replay can never race the first use
      const expiry = challenges.get(challenge);
      challenges.delete(challenge);
      if (!expiry || expiry < Date.now()) return json(res, 400, { error: "unknown, used or expired challenge" });

      const r = await verify(proof, { ...POLICY, challenge, accept: sets, registry });
      if (!r.valid) return json(res, 400, { error: r.reason });
      if (members[r.nullifier!]) return json(res, 409, { error: "already signed up", member: members[r.nullifier!] });

      members[r.nullifier!] = { category: r.category, organization: r.organization, mode: r.mode, createdAt: new Date().toISOString() };
      writeFileSync(DB, JSON.stringify(members, null, 2));
      return json(res, 201, { member: members[r.nullifier!], nullifier: r.nullifier });
    }

    json(res, 404, { error: "not found" });
  } catch (e) {
    json(res, 400, { error: (e as Error).message });
  }
});

// expired challenges are dropped lazily; sweep occasionally so the map cannot grow without bound
setInterval(() => {
  const now = Date.now();
  for (const [c, exp] of challenges) if (exp < now) challenges.delete(c);
}, 60_000).unref();

if (process.argv[1]?.endsWith("verifier-server.ts")) {
  const port = Number(process.env.PORT ?? 8787);
  server.listen(port, () => console.log(`ZERO verifier on :${port} scope=${POLICY.scope} accept=${POLICY.accept.join(",")}`));
}
