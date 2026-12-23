use zero_core::{MAX_DOMAIN_LENGTH, MAX_EMAIL_HEADER_LENGTH, student_claim};
use zkemail::{dkim::RSAPubkey, KEY_LIMBS_2048, Sequence};

/**
 * ZERO student credential (2048-bit RSA DKIM): prove "I control a mailbox at <domain>"
 * without revealing the address. See zero_core::student_claim.
 *
 * @return
 *   0: [modulus hash, redc hash] of the DKIM public key, checked against the ZERO university registry
 *   1: lowercased sender domain
 *   2: service-scoped nullifier
 */
fn main(
    header: BoundedVec<u8, MAX_EMAIL_HEADER_LENGTH>,
    pubkey: RSAPubkey<KEY_LIMBS_2048>,
    signature: [Field; KEY_LIMBS_2048],
    from_header_sequence: Sequence,
    from_address_sequence: Sequence,
    at_index: u32,
    scope: pub Field,
) -> pub ([Field; 2], BoundedVec<u8, MAX_DOMAIN_LENGTH>, Field) {
    assert(header.len() <= MAX_EMAIL_HEADER_LENGTH);
    pubkey.verify_dkim_signature(header, signature);
    let (domain, nullifier) =
        student_claim(header, from_header_sequence, from_address_sequence, at_index, scope);
    (pubkey.hash(), domain, nullifier)
}
