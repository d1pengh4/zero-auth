use zero_core::{
    email_claim, MAX_DKIM_FIELD_LARGE as DKIM_MAX, MAX_DOMAIN_LENGTH,
    MAX_EMAIL_HEADER_LENGTH_LARGE as MAX_EMAIL_HEADER_LENGTH, MAX_FROM_FIELD_LARGE as FROM_MAX, REGISTRY_DEPTH,
};
use zkemail::{dkim::RSAPubkey, KEY_LIMBS_1024, Sequence};

/**
 * ZERO email credential (1024-bit RSA DKIM, large signed headers up to 1536 bytes).
 * Prove "I control a mailbox at an organization in registry set S" without revealing the address.
 * Works for any organization set: universities, companies, public institutions, hospitals...
 *
 * @return (registry root, domain or empty if hidden, service-scoped nullifier)
 */
fn main(
    header: BoundedVec<u8, MAX_EMAIL_HEADER_LENGTH>,
    pubkey: RSAPubkey<KEY_LIMBS_1024>,
    signature: [Field; KEY_LIMBS_1024],
    from_header_sequence: Sequence,
    from_address_sequence: Sequence,
    at_index: u32,
    dkim_header_sequence: Sequence,
    timestamp_index: u32,
    registry_path: [Field; REGISTRY_DEPTH],
    registry_index: Field,
    scope: pub Field,
    reveal_domain: pub bool,
    min_timestamp: pub u64,
    // verifier-issued session nonce: binds the proof to one sign-up so a stolen proof is useless
    challenge: pub Field,
    // anonymous: nullifier from a device secret instead of the address (unlinkable, not duplicate-proof)
    anonymous: pub bool,
    secret: Field,
) -> pub (Field, BoundedVec<u8, MAX_DOMAIN_LENGTH>, Field) {
    assert(header.len() <= MAX_EMAIL_HEADER_LENGTH);
    // keep the challenge as a constrained witness so it can never be optimized out of the proof
    std::as_witness(challenge);
    pubkey.verify_dkim_signature(header, signature);
    let claim = email_claim::<_, _, DKIM_MAX, FROM_MAX>(
        header,
        pubkey.modulus,
        1024,
        from_header_sequence,
        from_address_sequence,
        at_index,
        dkim_header_sequence,
        timestamp_index,
        registry_path,
        registry_index,
        scope,
        reveal_domain,
        min_timestamp,
        anonymous,
        secret,
    );
    (claim.registry_root, claim.domain, claim.nullifier)
}
