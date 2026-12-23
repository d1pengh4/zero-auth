use std::hash::poseidon2::Poseidon2;

/// 2^20 enrolled members per category
global MEMBER_DEPTH: u32 = 20;
global MAX_DOMAIN_LENGTH: u32 = 64;
global DOMAIN_LIMBS: u32 = 3;

/**
 * ZERO Pass: the fast, reusable credential (~1s instead of ~20s per service).
 *
 * Enrollment (once): the heavy email circuit proves organization membership with
 * scope = "zero:enroll" and challenge = commitment = Poseidon2(secret). The enrollment log checks it,
 * enforces one active credential per person (the enroll nullifier), and appends
 *     leaf = Poseidon2(commitment, domain limbs (zero if not disclosed at enrollment), signed_at)
 * to the category's member tree.
 *
 * Here (every service): "I know the secret behind a leaf of this member tree".
 *   nullifier = Poseidon2(secret, scope): stable per person per service, unlinkable across services,
 *   and - unlike an address-derived nullifier - not recomputable from a member address list.
 *
 * @return (member tree root, domain or empty, nullifier)
 */
fn main(
    secret: Field,
    domain: BoundedVec<u8, MAX_DOMAIN_LENGTH>,
    signed_at: u64,
    member_path: [Field; MEMBER_DEPTH],
    member_index: Field,
    scope: pub Field,
    challenge: pub Field,
    reveal_domain: pub bool,
    min_timestamp: pub u64,
) -> pub (Field, BoundedVec<u8, MAX_DOMAIN_LENGTH>, Field) {
    assert(secret != 0, "Missing secret");
    std::as_witness(challenge);

    // same fixed-width domain packing as the email circuit (bytes past len are zero)
    let mut limbs: [Field; DOMAIN_LIMBS] = [0; DOMAIN_LIMBS];
    for i in 0..MAX_DOMAIN_LENGTH {
        let c = if i < domain.len() { domain.get_unchecked(i) } else { 0 };
        if i < DOMAIN_LIMBS * 31 {
            limbs[i / 31] = limbs[i / 31] * 256 + c as Field;
        }
    }

    let commitment = Poseidon2::hash([secret], 1);
    let leaf = Poseidon2::hash([commitment, limbs[0], limbs[1], limbs[2], signed_at as Field], 5);

    let bits: [u1; MEMBER_DEPTH] = member_index.to_le_bits();
    let mut node = leaf;
    for i in 0..MEMBER_DEPTH {
        node = if bits[i] == 1 {
            Poseidon2::hash([member_path[i], node], 2)
        } else {
            Poseidon2::hash([node, member_path[i]], 2)
        };
    }

    assert(signed_at >= min_timestamp, "Credential is older than min_timestamp");

    let nullifier = Poseidon2::hash([secret, scope], 2);
    let disclosed = if reveal_domain { domain } else { BoundedVec::new() };
    (node, disclosed, nullifier)
}
