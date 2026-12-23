# Noir 1.1 / bb 5.3 migration (parked)

Circuits on this branch compile and prove on Noir 1.1.0 + bb 5.3.0 without zkemail.nr
(its dependency chain - noir_base64, noir-bignum 0.6 - does not compile on Noir 1.x).

- `dkim/`: minimal RSA-SHA256 DKIM verification on bignum v0.11 + sha256 v0.3
  (PKCS#1 v1.5 check adapted from noir_rsa, MIT). BigNumParams::new range-checks the modulus.
- `core/`: unchanged logic; Poseidon2 now from the `poseidon` v0.4.0 package (same IV = len * 2^64,
  identical hashes and registry roots), `u1` -> `bool`, BoundedVec built with `from_parts`.

Measured (2048-bit, same loaded machine, interleaved):
- gates 129,353 -> 108,044 (still 2^17)
- native bb: ~7.7s -> ~6.3s; WASM bb.js: ~22s -> ~22s (no change)

To finish the migration, the SDK needs:
1. `@aztec/bb.js@5.3.0` / `@noir-lang/noir_js@1.1.0`: `new UltraHonkBackend(bytecode, await Barretenberg.new({threads}))`,
   verification via `UltraHonkVerifierBackend(api).verifyProof({ ...proof, verificationKey })`
2. redc computed with bignum 0.11's BARRETT_REDUCTION_OVERFLOW_BITS = 6:
   `redc = 2^(2*bits + 6) / n` (@mach-34/noir-bignum-paramgen still uses 4)
3. new VKs, browser bundling check for bb.js 5 WASM loading

Parked because the user-facing (WASM) proving time does not improve.
