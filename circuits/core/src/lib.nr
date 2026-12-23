use std::hash::pedersen_hash;
use zkemail::{headers::email_address::get_email_address, MAX_EMAIL_ADDRESS_LENGTH, Sequence};

pub global MAX_EMAIL_HEADER_LENGTH: u32 = 1024;
pub global MAX_DOMAIN_LENGTH: u32 = 64;
// ceil(MAX_EMAIL_ADDRESS_LENGTH / 31) packed limbs
global ADDRESS_LIMBS: u32 = 11;

/**
 * Key-size independent part of the ZERO student credential.
 * Must be called on a header whose DKIM signature has already been verified.
 *
 * @return (lowercased sender domain, nullifier = pedersen(lowercased address, scope))
 */
pub fn student_claim(
    header: BoundedVec<u8, MAX_EMAIL_HEADER_LENGTH>,
    from_header_sequence: Sequence,
    from_address_sequence: Sequence,
    at_index: u32,
    scope: Field,
) -> (BoundedVec<u8, MAX_DOMAIN_LENGTH>, Field) {
    let from = comptime { "from".as_bytes() };
    let address = get_email_address(header, from_header_sequence, from_address_sequence, from);
    let len = address.len();

    // normalize case so Kim@SNU.ac.kr and kim@snu.ac.kr map to the same nullifier
    let mut lower: [u8; MAX_EMAIL_ADDRESS_LENGTH] = [0; MAX_EMAIL_ADDRESS_LENGTH];
    for i in 0..MAX_EMAIL_ADDRESS_LENGTH {
        let c = address.get_unchecked(i);
        lower[i] = if (c >= 65) & (c <= 90) { c + 32 } else { c };
    }

    // exactly one '@', with a non-empty local part and domain
    assert((at_index > 0) & (at_index + 1 < len), "Invalid '@' position");
    assert(lower[at_index] == 64, "Expected '@' at at_index");
    for i in 0..MAX_EMAIL_ADDRESS_LENGTH {
        if (i < len) & (i != at_index) {
            assert(lower[i] != 64, "Multiple '@' in address");
        }
    }

    let domain_len = len - at_index - 1;
    assert(domain_len <= MAX_DOMAIN_LENGTH, "Domain too long");
    let mut domain: BoundedVec<u8, MAX_DOMAIN_LENGTH> = BoundedVec::new();
    for i in 0..MAX_DOMAIN_LENGTH {
        if i < domain_len {
            domain.set_unchecked(i, lower[at_index + 1 + i]);
        }
    }
    domain.len = domain_len;

    // nullifier preimage: address packed 31 bytes per field, then length and scope
    let mut preimage: [Field; ADDRESS_LIMBS + 2] = [0; ADDRESS_LIMBS + 2];
    for i in 0..MAX_EMAIL_ADDRESS_LENGTH {
        if i < len {
            let limb = i / 31;
            preimage[limb] = preimage[limb] * 256 + lower[i] as Field;
        }
    }
    preimage[ADDRESS_LIMBS] = len as Field;
    preimage[ADDRESS_LIMBS + 1] = scope;

    (domain, pedersen_hash(preimage))
}
