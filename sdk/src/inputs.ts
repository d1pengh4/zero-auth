import { DkimVerifier } from "@zk-email/helpers/dist/dkim/dkim-verifier.js";
import { writeToStream } from "@zk-email/helpers/dist/dkim/tools.js";
import { resolveDNSHTTP } from "@zk-email/helpers/dist/dkim/dns-over-http.js";
import * as NoirBignum from "@mach-34/noir-bignum-paramgen";
import forge from "node-forge";
import { scopeToField } from "./scope.js";
import { hashDkimKey, membership, type Registry, type RegistrySet } from "./registry.js";

/**
 * Capacities of the standard circuits (2^17 gates) and the large fallback (2^18, ~2x slower), mirroring
 * circuits/core: signed header, DKIM-Signature field (empty b=), From field.
 */
export const MAX_HEADER_LENGTH = 768;
export const MAX_HEADER_LENGTH_LARGE = 1536;
const LIMITS = { header: MAX_HEADER_LENGTH, dkim: 300, from: 160 };
const LIMITS_LARGE = { header: MAX_HEADER_LENGTH_LARGE, dkim: 1024, from: 256 };
/** SHA-256 padding needs 9 bytes after the message */
const fits = (bytes: number, max: number) => bytes + 9 <= max;

export type KeyBits = 1024 | 2048;

/** DNS TXT resolver, mailauth-compatible: (name, "TXT") => records (chunked or joined) */
export type Resolver = (name: string, type: string) => Promise<string[] | string[][]>;

export type EmailCircuitInput = Record<string, unknown>;

export interface PrepareOptions {
  scope: string;
  /** Registry set to prove membership in (e.g. Korean universities) */
  set: RegistrySet;
  /** Disclose which organization; false proves only "member of <set>" */
  revealDomain?: boolean;
  /** Prove the mail was signed at or after this unix time (seconds). 0 = no freshness claim */
  minTimestamp?: number;
  /** Verifier-issued session nonce; binds the proof to this sign-up so a stolen proof cannot be reused */
  challenge?: string;
  /** Internal: a raw field element as the challenge (ZERO Pass binds its commitment this way) */
  challengeField?: string;
  /**
   * Anonymous mode: derive the nullifier from this device secret (see newDeviceSecret) instead of the
   * address. Nobody, not even the organization, can link it to a person; the cost is that one member
   * can create several pseudonyms. Reuse the same secret to keep a stable pseudonym.
   */
  anonymousSecret?: string;
  resolver?: Resolver;
  /** Result of inspectEmail on the same mail, to skip repeating the DKIM check */
  inspection?: EmailInspection;
}

export interface PreparedEmail {
  inputs: EmailCircuitInput;
  keyBits: KeyBits;
  /** Uses the large-header circuit */
  large: boolean;
  domain: string;
  selector: string;
  /** DKIM t= value, if the signer set one */
  signedAt?: number;
}

/** What a mail contains and whether ZERO can use it, computed locally before spending time on a proof. */
export interface EmailInspection {
  domain: string;
  selector: string;
  keyBits: number;
  keyHash?: string;
  /** Size of the DKIM-signed header data the circuit has to hash */
  signedHeaderBytes: number;
  /** Needs the large circuit (long To/Cc/References): proving takes about twice as long */
  large?: boolean;
  /** DKIM t= (unix seconds), if the signer set one; required for freshness proofs */
  signedAt?: number;
  /** Registry entries whose (domain, key) match this mail; empty = key not registered (yet) */
  matches: { category: string; organization: string }[];
  /** Problems that make the mail unprovable, in plain language; empty means a proof can be generated */
  problems: string[];
  /** Internal: everything prepareEmailInputs needs, so the DKIM work is not repeated */
  _dkim?: any;
}

/**
 * Verify DKIM locally and report what this mail can prove. Never throws for user-fixable problems;
 * they are listed in `problems` instead (e.g. unregistered key, header too long).
 */
export async function inspectEmail(
  rawEmail: string | Uint8Array,
  opts: { registry?: Registry; resolver?: Resolver } = {},
): Promise<EmailInspection> {
  const verifier = new DkimVerifier({ resolver: opts.resolver ?? (resolveDNSHTTP as Resolver), skipBodyHash: true });
  await writeToStream(verifier, Buffer.from(rawEmail as any) as any);

  const problems: string[] = [];
  if (verifier.headerFrom.length !== 1) {
    return { domain: "", selector: "", keyBits: 0, signedHeaderBytes: 0, matches: [], problems: ["Email must have exactly one From address"] };
  }
  const domain = verifier.headerFrom[0].split("@")[1]?.toLowerCase() ?? "";
  const result = verifier.results.find((r: any) => r.signingDomain?.toLowerCase() === domain);
  if (!result) {
    const others = verifier.results.map((r: any) => r.signingDomain).filter(Boolean);
    return {
      domain, selector: "", keyBits: 0, signedHeaderBytes: 0, matches: [],
      problems: [`No DKIM signature from ${domain}${others.length ? ` (only from ${others.join(", ")}: a relay or mailing list?)` : ""}`],
    };
  }
  if (result.status.result !== "pass") {
    return { domain, selector: result.selector, keyBits: result.modulusLength ?? 0, signedHeaderBytes: 0, matches: [], problems: [`DKIM verification failed: ${result.status.comment}`] };
  }

  const keyBits = result.modulusLength;
  if (keyBits !== 1024 && keyBits !== 2048) problems.push(`Unsupported DKIM key size: ${keyBits}`);
  const headers: Buffer = result.status.signature_header;
  // works for relaxed and simple header canonicalization (original case, folded lines)
  const text = headers.toString("latin1");
  const fromSeq = findField(text, "from");
  const dkimSeq = findField(text, "dkim-signature", true);
  if (!fromSeq) problems.push("Signed headers do not include From");
  if (!dkimSeq || Number(dkimSeq.index) + Number(dkimSeq.length) !== text.length) {
    problems.push("Could not locate the DKIM-Signature being verified");
  }
  const size = { header: headers.length + 9, dkim: Number(dkimSeq?.length ?? 0), from: Number(fromSeq?.length ?? 0) };
  const within = (l: typeof LIMITS) => size.header <= l.header && size.dkim <= l.dkim && size.from <= l.from;
  const large = !within(LIMITS);
  // beyond the large circuit too: ask for a shorter mail
  if (!within(LIMITS_LARGE)) {
    problems.push(`Signed header too long (${headers.length} bytes, max ${MAX_HEADER_LENGTH_LARGE - 9}); send a new mail to yourself with a short subject`);
  }
  const signedAt = dkimSeq ? findTimestamp(headers, dkimSeq).value : undefined;

  const publicKeyPem = result.publicKey.toString();
  const keyHash = keyBits === 1024 || keyBits === 2048 ? (await hashDkimKey(publicKeyPem)).keyHash : undefined;
  const matches = (opts.registry ?? []).flatMap((o) =>
    o.domain === domain && o.keys.some((k) => k.bits === keyBits && keyHash && BigInt(k.keyHash) === BigInt(keyHash))
      ? [{ category: o.category, organization: o.name }]
      : [],
  );

  return {
    domain, selector: result.selector, keyBits, keyHash, signedHeaderBytes: headers.length, large, signedAt, matches, problems,
    _dkim: { result, headers, publicKeyPem, dkimSeq },
  };
}

/**
 * Verify the DKIM signature locally and build circuit inputs.
 * Everything here runs on the user's device; the raw email never leaves it.
 */
export async function prepareEmailInputs(
  rawEmail: string | Uint8Array,
  opts: PrepareOptions,
): Promise<PreparedEmail> {
  const info = opts.inspection?._dkim ? opts.inspection : await inspectEmail(rawEmail, { resolver: opts.resolver });
  if (info.problems.length) throw new Error(info.problems[0]);
  const { result, headers, publicKeyPem, dkimSeq } = info._dkim;
  const fromDomain = info.domain;
  const keyBits = info.keyBits as KeyBits;

  const member = membership(opts.set, fromDomain, keyBits, info.keyHash!);
  if (!member) throw new Error(`${fromDomain} (${result.selector}, ${keyBits}-bit) is not in the "${opts.set.category}" registry`);

  // circuit inputs, built directly (zkemail's generator only understands relaxed canonicalization).
  // Bytes past the signed length are zero: nothing unsigned is left for the circuit to misread.
  const max = info.large ? MAX_HEADER_LENGTH_LARGE : MAX_HEADER_LENGTH;
  const storage = Array.from({ length: max }, (_, i) => String(i < headers.length ? headers[i] : 0));
  const modulus = BigInt(forge.pki.publicKeyFromPem(publicKeyPem).n.toString());
  const base = {
    header: { storage, len: String(headers.length) },
    pubkey: {
      modulus: NoirBignum.bnToLimbStrArray(modulus, keyBits),
      redc: NoirBignum.bnToRedcLimbStrArray(modulus, keyBits),
    },
    signature: NoirBignum.bnToLimbStrArray(BigInt(`0x${Buffer.from(result.signature, "base64").toString("hex")}`), keyBits),
  };

  const text = headers.toString("latin1");
  const fromHeaderSeq = findField(text, "from")!;
  const addrSeq = fromAddress(text, fromHeaderSeq);
  const address = text.slice(Number(addrSeq.index), Number(addrSeq.index) + Number(addrSeq.length));
  const at = address.indexOf("@");
  if (at <= 0 || address.indexOf("@", at + 1) !== -1) throw new Error("Malformed From address");

  const { index: timestampIndex, value: signedAt } = findTimestamp(headers, dkimSeq);
  const minTimestamp = opts.minTimestamp ?? 0;
  if (minTimestamp) {
    if (signedAt === undefined) throw new Error("This email has no DKIM timestamp (t=), cannot prove freshness");
    if (signedAt < minTimestamp) throw new Error("Email is too old; send a new one from your account");
  }

  return {
    inputs: {
      header: base.header,
      pubkey: base.pubkey,
      signature: base.signature,
      from_header_sequence: fromHeaderSeq,
      from_address_sequence: addrSeq,
      at_index: String(at),
      dkim_header_sequence: dkimSeq,
      timestamp_index: String(timestampIndex),
      registry_path: member.path,
      registry_index: String(member.index),
      scope: scopeToField(opts.scope),
      challenge: opts.challengeField ?? (opts.challenge ? scopeToField(`challenge:${opts.challenge}`) : "0"),
      anonymous: !!opts.anonymousSecret,
      secret: opts.anonymousSecret ?? "0",
      reveal_domain: opts.revealDomain ?? true,
      min_timestamp: String(minTimestamp),
    },
    keyBits,
    large: !!info.large,
    domain: fromDomain,
    selector: result.selector,
    signedAt,
  };
}

/** A random field element to use as an anonymous-mode device secret. Store it to keep a stable pseudonym. */
export function newDeviceSecret(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(31));
  return "0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

type Seq = { index: string; length: string };

/**
 * Find a header field by (case-insensitive) name in canonicalized header data. A field starts at the
 * beginning or right after CRLF, and ends at the next CRLF that is not a fold (CRLF + WSP).
 */
function findField(text: string, name: string, last = false): Seq | undefined {
  let found: Seq | undefined;
  for (let start = 0; start < text.length; ) {
    let end = start;
    for (;;) {
      const cr = text.indexOf("\r\n", end);
      if (cr < 0) { end = text.length; break; }
      if (text[cr + 2] === " " || text[cr + 2] === "\t") { end = cr + 2; continue; }
      end = cr;
      break;
    }
    if (text.slice(start, start + name.length + 1).toLowerCase() === name + ":") {
      found = { index: String(start), length: String(end - start) };
      if (!last) return found;
    }
    start = end + 2;
  }
  return found;
}

/** The address the circuit will accept: after the last '<' if any, else the last bare token. */
function fromAddress(text: string, field: Seq): Seq {
  const start = Number(field.index), end = start + Number(field.length);
  const value = text.slice(start, end);
  const lt = value.lastIndexOf("<");
  if (lt >= 0) {
    const close = value.indexOf(">", lt);
    return { index: String(start + lt + 1), length: String((close < 0 ? value.length : close) - lt - 1) };
  }
  const m = /[ :]([A-Za-z0-9._@-]+)\s*$/.exec(value);
  if (!m) throw new Error("Malformed From header");
  return { index: String(start + m.index + 1), length: String(m[1].length) };
}

/**
 * Locate `t=<digits>` as its own tag inside the DKIM-Signature field: ';' then optional whitespace and
 * at most one fold, exactly the prefixes the circuit accepts.
 */
function findTimestamp(headers: Buffer, seq: Seq) {
  const field = headers.subarray(Number(seq.index), Number(seq.index) + Number(seq.length)).toString("latin1");
  const m = /;([ \t]?\r\n[ \t]|[ \t])?t=(\d{9,12})(?=[;\s]|$)/.exec(field);
  if (!m) return { index: 0, value: undefined };
  return { index: Number(seq.index) + m.index + 1 + (m[1]?.length ?? 0), value: Number(m[2]) };
}
