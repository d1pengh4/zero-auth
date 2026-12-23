/**
 * ZERO Pass enrollment log: the one place a heavy email proof is checked. Everything it holds is
 * public (commitments, leaves, roots, the proofs themselves), so anyone can mirror and re-verify it.
 *
 *   ZERO_REGISTRY=../registry/orgs.json npx tsx examples/enrollment-server.ts
 *
 *   POST /enroll { proof, commitment }  -> { category, index }    once per person (cooldown for new devices)
 *   GET  /members/:category             -> { leaves }            clients rebuild the tree locally
 *   GET  /roots                         -> { roots }             services accept these
 *   GET  /log/:category                 -> entries with proofs   for auditors
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import { buildSet, EnrollmentLog, type Registry } from "../src/index.js";

const registry: Registry = JSON.parse(readFileSync(process.env.ZERO_REGISTRY ?? "../registry/orgs.json", "utf8"));
const categories = [...new Set(registry.map((o) => o.category))];
export const log = new EnrollmentLog(await Promise.all(categories.map((c) => buildSet(registry, c))), registry);

// the log is public data, readable and writable from any wallet origin
const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "content-type", "access-control-allow-methods": "GET, POST, OPTIONS" };
const json = (res: ServerResponse, status: number, body: unknown) =>
  res.writeHead(status, { "content-type": "application/json", ...CORS }).end(JSON.stringify(body));

async function body(req: IncomingMessage, limit = 64 * 1024) {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    if ((size += c.length) > limit) throw new Error("body too large");
    chunks.push(c);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

export const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", "http://x");
    if (req.method === "OPTIONS") return res.writeHead(204, CORS).end();
    if (req.method === "POST" && url.pathname === "/enroll") {
      const { proof, commitment } = await body(req);
      const r = await log.enroll(proof, commitment);
      return r.ok ? json(res, 201, r) : json(res, 400, { error: r.reason });
    }
    if (req.method === "GET" && url.pathname.startsWith("/members/")) {
      return json(res, 200, { leaves: log.leaves(decodeURIComponent(url.pathname.slice(9))) });
    }
    if (req.method === "GET" && url.pathname === "/roots") return json(res, 200, { roots: log.acceptedRoots() });
    if (req.method === "GET" && url.pathname.startsWith("/log/")) {
      return json(res, 200, { entries: log.entries.get(decodeURIComponent(url.pathname.slice(5))) ?? [] });
    }
    json(res, 404, { error: "not found" });
  } catch (e) {
    json(res, 400, { error: (e as Error).message });
  }
});

if (process.argv[1]?.endsWith("enrollment-server.ts")) {
  const port = Number(process.env.PORT ?? 8788);
  server.listen(port, () => console.log(`ZERO enrollment log on :${port} (${categories.join(", ")})`));
}
