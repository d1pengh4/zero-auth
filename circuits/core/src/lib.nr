use std::hash::pedersen_hash;
use poseidon::poseidon::bn254::{hash_2, hash_6};
use zkemail::{
    headers::{constrain_header_field, email_address::get_email_address},
    MAX_EMAIL_ADDRESS_LENGTH, Sequence,
};

pub global MAX_EMAIL_HEADER_LENGTH: u32 = 1024;
pub global MAX_DOMAIN_LENGTH: u32 = 64;
/// 2^10 = 1024 (organization, key) leaves per registry set
pub global REGISTRY_DEPTH: u32 = 10;
// upstream caps DKIM-Signature at 300 bytes; Google/Microsoft headers can exceed that
global MAX_DKIM_HEADER_FIELD_LENGTH: u32 = 512;
// ceil(MAX_EMAIL_ADDRESS_LENGTH / 31) packed limbs
global ADDRESS_LIMBS: u32 = 11;
global DOMAIN_LIMBS: u32 = 3;
global MAX_TIMESTAMP_DIGITS: u32 = 12;

pub struct Claim {
    /// Merkle root of the registry set the key+domain belongs to (e.g. "Korean universities")
    pub registry_root: Field,
    /// lowercased sender domain, or empty when the prover chose not to reveal it
    pub domain: BoundedVec<u8, MAX_DOMAIN_LENGTH>,
    /// pedersen(lowercased address, scope): one account per person per service
    pub nullifier: Field,
}

/**
 * Key-size independent part of the ZERO email credential.
 * Must be called on a header whose DKIM signature has already been verified with `pubkey_hash`.
 *
 * Proves: "I control <local>@<domain>, (domain, DKIM key) is a leaf of the registry set,
 *          and (optionally) the mail was signed at or after min_timestamp".
 */
pub fn email_claim(
    header: BoundedVec<u8, MAX_EMAIL_HEADER_LENGTH>,
    pubkey_hash: [Field; 2],
    key_bits: Field,
    from_header_sequence: Sequence,
    from_address_sequence: Sequence,
    at_index: u32,
    dkim_header_sequence: Sequence,
    timestamp_index: u32,
    registry_path: [Field; REGISTRY_DEPTH],
    registry_index: Field,
    scope: Field,
    reveal_domain: bool,
    min_timestamp: u64,
) -> Claim {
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
    let mut domain_limbs: [Field; DOMAIN_LIMBS] = [0; DOMAIN_LIMBS];
    for i in 0..MAX_DOMAIN_LENGTH {
        let c = if i < domain_len { lower[at_index + 1 + i] } else { 0 };
        domain.set_unchecked(i, c);
        // fixed-width packing (zero padded): limb j holds bytes [31j, 31j+31)
        if i < DOMAIN_LIMBS * 31 {
            domain_limbs[i / 31] = domain_limbs[i / 31] * 256 + c as Field;
        }
    }
    domain.len = domain_len;

    // registry membership: leaf binds the DKIM key to the exact domain it may sign for,
    // and to the circuit size (a 1024-bit key zero-padded into the 2048 circuit hashes identically)
    let leaf = hash_6([
        pubkey_hash[0], pubkey_hash[1], domain_limbs[0], domain_limbs[1], domain_limbs[2], key_bits,
    ]);
    let registry_root = merkle_root(leaf, registry_index, registry_path);

    if min_timestamp != 0 {
        let t = dkim_timestamp(header, dkim_header_sequence, timestamp_index);
        assert(t >= min_timestamp, "Email is older than min_timestamp");
    }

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

    let disclosed = if reveal_domain { domain } else { BoundedVec::new() };
    Claim { registry_root, domain: disclosed, nullifier: pedersen_hash(preimage) }
}

fn merkle_root(leaf: Field, index: Field, path: [Field; REGISTRY_DEPTH]) -> Field {
    let bits: [u1; REGISTRY_DEPTH] = index.to_le_bits();
    let mut node = leaf;
    for i in 0..REGISTRY_DEPTH {
        node = if bits[i] == 1 { hash_2([path[i], node]) } else { hash_2([node, path[i]]) };
    }
    node
}

/// Parse the signer-set `t=` tag (unix seconds) from the signed DKIM-Signature header.
fn dkim_timestamp(
    header: BoundedVec<u8, MAX_EMAIL_HEADER_LENGTH>,
    dkim_header_sequence: Sequence,
    timestamp_index: u32,
) -> u64 {
    let name: [u8; 14] = comptime { "dkim-signature".as_bytes() };
    constrain_header_field::<MAX_EMAIL_HEADER_LENGTH, MAX_DKIM_HEADER_FIELD_LENGTH, 14>(
        header,
        dkim_header_sequence,
        name,
    );
    assert(
        (timestamp_index > dkim_header_sequence.index + 1)
            & (timestamp_index + MAX_TIMESTAMP_DIGITS < dkim_header_sequence.end_index() + 1),
        "t= outside DKIM-Signature",
    );
    // the tag must start a new tag-spec: "; t=" or ";t=" (relaxed canonicalization)
    let space_prefixed = (header.get_unchecked(timestamp_index - 2) == 59)
        & (header.get_unchecked(timestamp_index - 1) == 32);
    assert(
        (header.get_unchecked(timestamp_index - 1) == 59) | space_prefixed,
        "t= must follow ';' or '; '",
    );
    assert(header.get_unchecked(timestamp_index) == 116, "Expected 't'");
    assert(header.get_unchecked(timestamp_index + 1) == 61, "Expected '='");

    let mut t: u64 = 0;
    let mut done = false;
    let mut digits: u32 = 0;
    for i in 0..MAX_TIMESTAMP_DIGITS {
        let c = header.get_unchecked(timestamp_index + 2 + i);
        let is_digit = (c >= 48) & (c <= 57);
        if !done {
            if is_digit {
                t = t * 10 + (c - 48) as u64;
                digits += 1;
            } else {
                assert((c == 59) | (c == 32) | (c == 13), "t= must end with ';'");
                done = true;
            }
        }
    }
    assert(done & (digits >= 9), "Malformed t= value");
    t
}
