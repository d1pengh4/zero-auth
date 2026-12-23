# @zero-id/sdk

Prove membership of an organization (university, company, public institution, hospital) from a
DKIM-signed email, without revealing the address, name or message. Noir + UltraHonk, runs in the
browser and Node.

```bash
npm i @zero-id/sdk
```

## Prover (user's browser)

```ts
import { preload, inspectEmail, prove, buildSet } from "@zero-id/sdk";
import registry from "./orgs.json"; // ZERO registry: organizations and their DKIM keys

preload();                                        // warm the prover on page load
const info = await inspectEmail(eml, { registry }); // local pre-flight: domain, key, problems
if (info.problems.length) showToUser(info.problems);

const proof = await prove(eml, {
  scope: "campus-market.kr",          // your service; nullifiers differ per scope
  challenge,                          // from your server, single use
  set: await buildSet(registry, "university"),
  revealDomain: true,                 // false: prove only "member of the set"
  minTimestamp: now - 30 * 86400,     // optional freshness (needs DKIM t=)
  inspection: info,
});
// send `proof` (≈14 KB JSON) to your server; the email never leaves the device
```

## Verifier (your server)

```ts
import { verify, buildSet } from "@zero-id/sdk";

const r = await verify(proof, {
  scope: "campus-market.kr",
  challenge,                          // the one you issued; consume it
  accept: [universities],             // sets built from the registry
  maxAgeDays: 30,                     // optional
  allowAnonymous: false,              // default: unique (duplicate-proof) members only
  registry,                           // to name a disclosed organization
});
if (r.valid) saveMember(r.nullifier, r.category, r.organization); // no personal data
```

A complete service (challenge issuance, duplicate detection) is in `examples/verifier-server.ts`.

## API

| Function | |
|---|---|
| `inspectEmail(eml, { registry?, resolver? })` | DKIM check and report: domain, selector, key size, signed header size, `t=`, registry matches, blocking `problems` |
| `prove(eml, options)` | Generate a proof. Options: `scope`, `set`, `challenge`, `revealDomain`, `minTimestamp`, `anonymousSecret`, `inspection`, `threads` |
| `verify(proof, options)` | Policy checks + SNARK. Options: `scope`, `accept`, `challenge`, `maxAgeDays`, `requireDomain`, `minKeyBits`, `allowAnonymous`, `registry` |
| `buildSet(registry, category)` | Merkle set of one category's active keys |
| `preload()` / `destroy()` | Warm up / release the prover |
| `newDeviceSecret()` | Secret for anonymous mode (store it to keep a stable pseudonym) |
| `hashDkimKey(pem)` | Registry key hash |

## Nullifier modes

- **unique** (default): one value per person per scope, blocks duplicate accounts. Anyone holding the
  member address list (including the organization) can recompute it.
- **anonymous** (`anonymousSecret`): derived from a device secret, unlinkable even by the
  organization, but one member can create several pseudonyms. Verifiers opt in with `allowAnonymous`.

Both at once is impossible without a trusted third party. See `SECURITY.md` in the repository for the
full threat model, fixed findings and known limits.

## Requirements and limits

- Node ≥ 20 or a modern browser. Browsers need cross-origin isolation (COOP/COEP) for multithreaded proving.
- RSA-1024/2048 DKIM keys, relaxed header canonicalization, signed header ≤ 759 bytes, address ≤ 128 chars.
- Circuit artifacts are tied to the exact `@aztec/bb.js` / `@noir-lang/noir_js` versions in `package.json`.

MIT
