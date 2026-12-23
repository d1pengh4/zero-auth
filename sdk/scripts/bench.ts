/** Time proof generation per circuit (cold = first proof incl. setup, warm = subsequent). */
import { readFileSync } from "node:fs";
import { prove, verify, preload, buildSet, destroy, type Registry, type Resolver } from "../src/index.js";

const fx = (f: string) => readFileSync(new URL(`../../fixtures/${f}`, import.meta.url), "utf8");
const dns: Record<string, string> = JSON.parse(fx("test-dns.json"));
const resolver: Resolver = async (name) => [[dns[name]]];
const set = await buildSet(JSON.parse(fx("test-registry.json")) as Registry, "university");

const tp = performance.now();
await preload({ threads: 4 });
console.log(`preload ${((performance.now() - tp) / 1000).toFixed(1)}s (runs in background while the user picks a file)`);

for (const [label, file] of [["2048", "student.eml"], ["1024", "student-1024.eml"]]) {
  const times: number[] = [];
  let p;
  for (let i = 0; i < 3; i++) {
    const t = performance.now();
    p = await prove(fx(file), { scope: "bench", set, resolver, threads: 4 });
    times.push(performance.now() - t);
  }
  const t = performance.now();
  const r = await verify(p!, { scope: "bench", accept: [set] });
  const v = performance.now() - t;
  console.log(`${label}-bit: after preload ${(times[0] / 1000).toFixed(1)}s, then ${(times[1] / 1000).toFixed(1)}s / ${(times[2] / 1000).toFixed(1)}s, verify ${v.toFixed(0)}ms valid=${r.valid}`);
}
await destroy();
