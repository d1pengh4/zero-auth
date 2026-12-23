use std::hash::pedersen_hash;
use std::hash::poseidon2::Poseidon2;
use zkemail::Sequence;

/// Standard circuits: signed header <= 768 bytes (a "send to self" mail is ~400). 2^17 gates.
pub global MAX_EMAIL_HEADER_LENGTH: u32 = 768;
/// Large circuits for long signed headers (replies with long To/Cc/References). 2^18 gates.
pub global MAX_EMAIL_HEADER_LENGTH_LARGE: u32 = 1536;
pub global MAX_DOMAIN_LENGTH: u32 = 64;
/// 2^10 = 1024 (organization, key) leaves per registry set
pub global REGISTRY_DEPTH: u32 = 10;
// DKIM-Signature field (with empty b=) and From field capacities. Real mail: DKIM ~205-235 bytes
// (Samsung, SKKU/Naver Works, UOS/SpamSniper, iCloud, Outlook), SK hynix 859 (very long h= list).
pub global MAX_DKIM_FIELD: u32 = 300;
pub global MAX_FROM_FIELD: u32 = 160;
pub global MAX_DKIM_FIELD_LARGE: u32 = 1024;
pub global MAX_FROM_FIELD_LARGE: u32 = 256;
// RFC 5321 allows 320, but every loop over the address costs gates; organization mailboxes are far
// shorter. 128 keeps the circuit under 2^17 gates (half the proving time of 2^18).
pub global MAX_ADDRESS_LENGTH: u32 = 128;
// ceil(MAX_ADDRESS_LENGTH / 31) packed limbs
global ADDRESS_LIMBS: u32 = 5;
global CR: u8 = 13;
global LF: u8 = 10;
global SP: u8 = 32;
global HT: u8 = 9;

fn to_lower(c: u8) -> u8 {
    if (c >= 65) & (c <= 90) { c + 32 } else { c }
}

fn is_wsp(c: u8) -> bool {
    (c == SP) | (c == HT)
}
// allowable chars (mirrors zkemail): "A-Za-z0-9._-@" = 1, "<: " = 2, ">\r\n" = 3
global EMAIL_ADDRESS_CHAR_TABLE: [u8; 123] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 0, 2, 0, 3, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
];
global DOMAIN_LIMBS: u32 = 3;
global MAX_TIMESTAMP_DIGITS: u32 = 12;

pub struct Claim {
    /// Merkle root of the registry set the key+domain belongs to (e.g. "Korean universities")
    pub registry_root: Field,
    /// lowercased sender domain, or empty when the prover chose not to reveal it
    pub domain: BoundedVec<u8, MAX_DOMAIN_LENGTH>,
    /// unique mode: pedersen(lowercased address, scope), one account per person per service
    /// anonymous mode: pedersen(device secret, scope), a pseudonym nobody (not even the org) can link
    pub nullifier: Field,
}

/**
 * Key-size independent part of the ZERO email credential.
 * Must be called on a header whose DKIM signature has already been verified with `modulus`.
 *
 * Proves: "I control <local>@<domain>, (domain, DKIM key) is a leaf of the registry set,
 *          and (optionally) the mail was signed at or after min_timestamp".
 */
pub fn email_claim<let KEY_LIMBS: u32, let N: u32, let DKIM_MAX: u32, let FROM_MAX: u32>(
    header: BoundedVec<u8, N>,
    modulus: [Field; KEY_LIMBS],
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
    anonymous: bool,
    secret: Field,
) -> Claim {
    let (lower, len) = from_address::<N, FROM_MAX>(header, from_header_sequence, from_address_sequence, at_index);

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
    // and to the circuit size (a 1024-bit key zero-padded into the 2048 circuit would hash differently
    // only by limb count, so bind it explicitly). Only the modulus is committed: the RSA constraints
    // depend on it alone (redc is an unconstrained Barrett hint).
    // Poseidon2 is a native bb black box: far cheaper than the circom-style Poseidon.
    let key_hash = Poseidon2::hash(modulus, KEY_LIMBS);
    let leaf = Poseidon2::hash([key_hash, domain_limbs[0], domain_limbs[1], domain_limbs[2], key_bits], 5);
    let registry_root = merkle_root(leaf, registry_index, registry_path);

    if min_timestamp != 0 {
        let t = dkim_timestamp::<N, DKIM_MAX>(header, dkim_header_sequence, timestamp_index);
        assert(t >= min_timestamp, "Email is older than min_timestamp");
    }

    // nullifier preimage: address packed 31 bytes per field, then length and scope
    let mut preimage: [Field; ADDRESS_LIMBS + 2] = [0; ADDRESS_LIMBS + 2];
    for i in 0..MAX_ADDRESS_LENGTH {
        if i < len {
            let limb = i / 31;
            preimage[limb] = preimage[limb] * 256 + lower[i] as Field;
        }
    }
    preimage[ADDRESS_LIMBS] = len as Field;
    preimage[ADDRESS_LIMBS + 1] = scope;

    // Address-derived nullifiers stop duplicate accounts but anyone holding the member list (the org,
    // an HR team running the "anonymous" board) can recompute them. Anonymous mode trades duplicate-
    // account protection for unlinkability; the verifier sees which mode was used and sets policy.
    let nullifier = if anonymous {
        assert(secret != 0, "Anonymous mode needs a device secret");
        pedersen_hash([secret, scope, 1])
    } else {
        pedersen_hash(preimage)
    };
    let disclosed = if reveal_domain { domain } else { BoundedVec::new() };
    Claim { registry_root, domain: disclosed, nullifier }
}

/**
 * Extract the From address, lowercased, in one pass over MAX_ADDRESS_LENGTH bytes.
 * Constrains: a real, uninterrupted "from:" header field; the address is the bracketed one if a '<'
 * is present; only address characters; exactly one '@' at at_index with non-empty local part and domain.
 */
fn from_address<let N: u32, let FROM_MAX: u32>(
    header: BoundedVec<u8, N>,
    field: Sequence,
    addr: Sequence,
    at_index: u32,
) -> ([u8; MAX_ADDRESS_LENGTH], u32) {
    let field_end = field.end_index();
    assert(field_end <= header.len(), "From field out of bounds");
    assert(field.length <= FROM_MAX, "From field too long");
    if field.index != 0 {
        assert(header.get_unchecked(field.index - 2) == CR, "From field must start with CRLF");
        assert(header.get_unchecked(field.index - 1) == LF, "From field must start with CRLF");
    }
    if field_end != header.len() {
        assert(header.get_unchecked(field_end) == CR, "From field must end with CRLF");
        assert(header.get_unchecked(field_end + 1) == LF, "From field must end with CRLF");
        // a CRLF followed by whitespace is a fold (simple canonicalization), not the end of the field
        assert(!is_wsp(header.get_unchecked(field_end + 2)), "From field ends inside a folded line");
    }
    // header names are lowercased by relaxed canonicalization but keep their case under simple
    let name = comptime { "from:".as_bytes() };
    for i in 0..5 {
        assert(to_lower(header.get_unchecked(field.index + i)) == name[i], "Not a From field");
    }

    // one logical line: any CR must start a fold (CR LF WSP); remember the last '<'
    let mut last_angle_bracket = 0;
    let mut prev2: u8 = 0;
    let mut prev1: u8 = 0;
    for i in 5..FROM_MAX {
        let index = field.index + i;
        if index < field_end {
            let byte = header.get_unchecked(index);
            if prev2 == CR {
                assert((prev1 == LF) & is_wsp(byte), "From field must not contain line breaks");
            }
            if byte == 0x3c {
                last_angle_bracket = index;
            }
            prev2 = prev1;
            prev1 = byte;
        }
    }
    // a CR in the last two bytes would end the field without its fold whitespace
    assert((prev1 != CR) & (prev2 != CR), "From field must not end in a line break");
    if last_angle_bracket != 0 {
        assert(addr.index == last_angle_bracket + 1, "Address must follow the last '<'");
    }

    let len = addr.length;
    let addr_end = addr.end_index();
    assert((addr.index >= field.index + 5) & (addr_end <= field_end), "Address outside From field");
    assert(len <= MAX_ADDRESS_LENGTH, "Address too long");
    assert(EMAIL_ADDRESS_CHAR_TABLE[header.get_unchecked(addr.index - 1) as u32] == 2, "Bad char before address");
    if addr_end < header.len() {
        assert(EMAIL_ADDRESS_CHAR_TABLE[header.get_unchecked(addr_end) as u32] == 3, "Bad char after address");
    }
    assert((at_index > 0) & (at_index + 1 < len), "Invalid '@' position");

    let mut lower: [u8; MAX_ADDRESS_LENGTH] = [0; MAX_ADDRESS_LENGTH];
    for i in 0..MAX_ADDRESS_LENGTH {
        if i < len {
            let c = header.get_unchecked(addr.index + i);
            assert(EMAIL_ADDRESS_CHAR_TABLE[c as u32] == 1, "Invalid address character");
            // exactly one '@'
            assert((c == 64) == (i == at_index), "Expected exactly one '@' at at_index");
            // normalize case so Kim@SNU.ac.kr and kim@snu.ac.kr map to the same nullifier
            lower[i] = if (c >= 65) & (c <= 90) { c + 32 } else { c };
        }
    }
    (lower, len)
}

fn merkle_root(leaf: Field, index: Field, path: [Field; REGISTRY_DEPTH]) -> Field {
    let bits: [u1; REGISTRY_DEPTH] = index.to_le_bits();
    let mut node = leaf;
    for i in 0..REGISTRY_DEPTH {
        node = if bits[i] == 1 {
            Poseidon2::hash([path[i], node], 2)
        } else {
            Poseidon2::hash([node, path[i]], 2)
        };
    }
    node
}

/**
 * Parse the signer-set `t=` tag (unix seconds) from the DKIM-Signature being verified.
 *
 * RFC 6376 3.7: the signature's own header is hashed last, without a trailing CRLF. Requiring the
 * field to end exactly at header.len() makes it unique, so a DKIM-Signature-looking header injected
 * elsewhere in the signed data cannot supply the timestamp. All reads stay inside the field: bytes past
 * header.len() are unsigned witness padding an attacker could fill with extra digits.
 */
fn dkim_timestamp<let N: u32, let DKIM_MAX: u32>(
    header: BoundedVec<u8, N>,
    field: Sequence,
    timestamp_index: u32,
) -> u64 {
    let end = field.end_index();
    assert(end == header.len(), "DKIM-Signature must be the last signed header");
    assert(field.length <= DKIM_MAX, "DKIM-Signature too long");
    assert(field.index >= 2, "DKIM-Signature must start with CRLF");
    assert(header.get_unchecked(field.index - 2) == CR, "DKIM-Signature must start with CRLF");
    assert(header.get_unchecked(field.index - 1) == LF, "DKIM-Signature must start with CRLF");
    let name = comptime { "dkim-signature:".as_bytes() };
    for i in 0..15 {
        assert(to_lower(header.get_unchecked(field.index + i)) == name[i], "Not a DKIM-Signature field");
    }
    // one logical line: any CR must start a fold (CR LF WSP), checked with one read per byte
    let mut prev2: u8 = 0;
    let mut prev1: u8 = 0;
    for i in 15..DKIM_MAX {
        let index = field.index + i;
        if index < end {
            let byte = header.get_unchecked(index);
            if prev2 == CR {
                assert((prev1 == LF) & is_wsp(byte), "DKIM-Signature must not contain line breaks");
            }
            prev2 = prev1;
            prev1 = byte;
        }
    }
    assert((prev1 != CR) & (prev2 != CR), "DKIM-Signature must not end in a line break");

    // the tag starts a new tag-spec: ';' then optional folding whitespace
    // (";t=", "; t=", ";\r\n\tt=", "; \r\n\tt="), strictly inside the field
    assert((timestamp_index >= field.index + 20) & (timestamp_index + 2 < end), "t= outside DKIM-Signature");
    let p1 = header.get_unchecked(timestamp_index - 1);
    let p2 = header.get_unchecked(timestamp_index - 2);
    let p3 = header.get_unchecked(timestamp_index - 3);
    let p4 = header.get_unchecked(timestamp_index - 4);
    let p5 = header.get_unchecked(timestamp_index - 5);
    let folded = is_wsp(p1) & (p2 == LF) & (p3 == CR);
    assert(
        (p1 == 59) | (is_wsp(p1) & (p2 == 59)) | (folded & (p4 == 59)) | (folded & is_wsp(p4) & (p5 == 59)),
        "t= must start a new tag",
    );
    assert(header.get_unchecked(timestamp_index) == 116, "Expected 't'");
    assert(header.get_unchecked(timestamp_index + 1) == 61, "Expected '='");

    let mut t: u64 = 0;
    let mut done = false;
    let mut digits: u32 = 0;
    for i in 0..MAX_TIMESTAMP_DIGITS + 1 {
        let index = timestamp_index + 2 + i;
        let in_field = index < end;
        let c = header.get_unchecked(index);
        if !done {
            if in_field & (c >= 48) & (c <= 57) {
                t = t * 10 + (c - 48) as u64;
                digits += 1;
            } else {
                // value ends at a tag separator, whitespace or a fold, or at the end of the field,
                // never in the unsigned padding
                assert(!in_field | (c == 59) | is_wsp(c) | (c == CR), "t= must end with ';'");
                done = true;
            }
        }
    }
    assert(done & (digits >= 9) & (digits <= MAX_TIMESTAMP_DIGITS), "Malformed t= value");
    t
}

#[test]
fn test_timestamp_ignores_unsigned_padding() {
    // signed data ends right after the t= digits; the attacker appends "99" in the unsigned padding
    let signed = "x:y\r\ndkim-signature:v=1; t=1700000000".as_bytes();
    let mut storage = [0; MAX_EMAIL_HEADER_LENGTH];
    for i in 0..signed.len() {
        storage[i] = signed[i];
    }
    storage[signed.len()] = 57;
    storage[signed.len() + 1] = 57;
    let header = BoundedVec::from_parts(storage, signed.len());
    let field = Sequence { index: 5, length: signed.len() - 5 };
    assert(dkim_timestamp::<MAX_EMAIL_HEADER_LENGTH, MAX_DKIM_FIELD>(header, field, signed.len() - 12) == 1700000000);
}

#[test(should_fail_with = "DKIM-Signature must be the last signed header")]
fn test_timestamp_rejects_non_final_dkim_field() {
    let signed = "x:y\r\ndkim-signature:v=1; t=9999999999;\r\nfrom:a@b.c".as_bytes();
    let mut storage = [0; MAX_EMAIL_HEADER_LENGTH];
    for i in 0..signed.len() {
        storage[i] = signed[i];
    }
    let header = BoundedVec::from_parts(storage, signed.len());
    let _ = dkim_timestamp::<MAX_EMAIL_HEADER_LENGTH, MAX_DKIM_FIELD>(header, Sequence { index: 5, length: 34 }, 27);
}
