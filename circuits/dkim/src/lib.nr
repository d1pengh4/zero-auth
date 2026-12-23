//! Minimal RSA-SHA256 DKIM verification for ZERO, on current Noir (>= 1.1).
//! PKCS#1 v1.5 check adapted from noir_rsa (MIT, github.com/noir-lang/noir_rsa) onto bignum v0.11;
//! replaces the zkemail.nr dependency chain, which does not compile on Noir 1.x.
use bignum::{params::BigNumParams, RuntimeBigNum};

pub struct Sequence {
    pub index: u32,
    pub length: u32,
}

impl Sequence {
    pub fn end_index(self) -> u32 {
        self.index + self.length
    }
}

pub global KEY_LIMBS_1024: u32 = 9;
pub global KEY_LIMBS_2048: u32 = 18;
global RSA_EXPONENT: u32 = 65537;

/// Field-encoded 120-bit limbs, as produced by the SDK (same shape as zkemail.nr's RSAPubkey).
pub struct RSAPubkey<let KEY_LIMBS: u32> {
    pub modulus: [Field; KEY_LIMBS],
    /// Barrett parameter: an unconstrained hint only (bignum docs); never committed or trusted
    pub redc: [Field; KEY_LIMBS],
}

fn to_u128<let N: u32>(limbs: [Field; N]) -> [u128; N] {
    limbs.map(|x: Field| x as u128)
}

/// Verify a DKIM RSA-SHA256 signature over the canonicalized signed header bytes.
/// BigNumParams::new range-checks the modulus limbs and pins its exact bit length.
pub fn verify_dkim_signature<let KEY_LIMBS: u32, let MOD_BITS: u32, let MAX_HEADER_LENGTH: u32>(
    pubkey: RSAPubkey<KEY_LIMBS>,
    header: BoundedVec<u8, MAX_HEADER_LENGTH>,
    signature: [Field; KEY_LIMBS],
) {
    let hash = sha256::sha256_var(header.storage(), header.len());
    let params: BigNumParams<KEY_LIMBS, MOD_BITS> =
        BigNumParams::new(false, to_u128(pubkey.modulus), to_u128(pubkey.redc));
    let sig: RuntimeBigNum<KEY_LIMBS, MOD_BITS> = RuntimeBigNum::from_array(params, to_u128(signature));
    sig.validate_in_range();
    verify_sha256_pkcs1v15(hash, sig, RSA_EXPONENT);
}

fn verify_sha256_pkcs1v15<let N: u32, let MOD_BITS: u32>(
    msg_hash: [u8; 32],
    sig: RuntimeBigNum<N, MOD_BITS>,
    exponent: u32,
) {
    assert(exponent == 65537, "Only e = 65537 is supported");
    // sig^65537 = sig^(2^16) * sig
    let mut x = sig.sqr();
    for _ in 1..16 {
        x = x.sqr();
    }
    x = x * sig;
    let em: [u8; (MOD_BITS + 7) / 8] = x.to_le_bytes();
    // EM (little endian) = hash || DigestInfo(SHA-256) || 0x00 || 0xFF.. || 0x01 || 0x00
    for i in 0..32 {
        assert(em[31 - i] == msg_hash[i], "Signature does not match header hash");
    }
    let prefix: [u8; 19] = [32, 4, 0, 5, 1, 2, 4, 3, 101, 1, 72, 134, 96, 9, 6, 13, 48, 49, 48];
    for i in 32..51 {
        assert(em[i] == prefix[i - 32], "Bad DigestInfo");
    }
    assert(em[51] == 0, "Bad padding");
    let len = (MOD_BITS + 7) / 8;
    for i in 52..len - 2 {
        assert(em[i] == 255, "Bad padding");
    }
    assert(em[len - 2] == 1, "Bad padding");
    assert(em[len - 1] == 0, "Bad padding");
}
