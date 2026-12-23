import { DkimVerifier } from "@zk-email/helpers/dist/dkim/dkim-verifier.js";
import { writeToStream } from "@zk-email/helpers/dist/dkim/tools.js";
import { resolveDNSHTTP } from "@zk-email/helpers/dist/dkim/dns-over-http.js";
import { generateEmailVerifierInputsFromDKIMResult } from "@zk-email/zkemail-nr";
import { getAddressHeaderSequence, getHeaderSequence } from "@zk-email/zkemail-nr/dist/utils.js";
import forge from "node-forge";
import { scopeToField } from "./scope.js";
import { hashDkimKey, membership, type Registry, type RegistrySet } from "./registry.js";

/** Signed-header capacity of the standard circuits (2^17 gates) and the large fallback (2^18, ~2x slower). */
export const MAX_HEADER_LENGTH = 768;
export const MAX_HEADER_LENGTH_LARGE = 1536;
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
  // the circuit parses canonicalized header names ("from:"), which only relaxed canonicalization produces
  const dkimField = /(?:^|\r\n)dkim-signature:([^\r]*)$/.exec(headers.toString("latin1"))?.[1] ?? "";
  if (!/(?:^|;)\s*c=relaxed/.test(dkimField)) {
    problems.push("This mail server signs with simple header canonicalization, which is not supported yet");
  }
  // long signed headers fall back to the large circuit; beyond that, ask for a shorter mail
  if (!fits(headers.length, MAX_HEADER_LENGTH_LARGE)) {
    problems.push(`Signed header too long (${headers.length} bytes, max ${MAX_HEADER_LENGTH_LARGE - 9}); send a new mail to yourself with a short subject`);
  }
  const large = !fits(headers.length, MAX_HEADER_LENGTH);
  const dkimSeq = getHeaderSequence(headers, "dkim-signature");
  const { value: signedAt } = findTimestamp(headers, dkimSeq);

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

  const base = generateEmailVerifierInputsFromDKIMResult(
    {
      headers,
      body: Buffer.alloc(0),
      bodyHash: "",
      signingDomain: result.signingDomain,
      publicKey: BigInt(forge.pki.publicKeyFromPem(publicKeyPem).n.toString()),
      signature: BigInt(`0x${Buffer.from(result.signature, "base64").toString("hex")}`),
      selector: result.selector,
      algo: result.algo,
      format: result.format,
      modulusLength: keyBits,
    },
    { ignoreBodyHashCheck: true, maxHeadersLength: info.large ? MAX_HEADER_LENGTH_LARGE : MAX_HEADER_LENGTH },
  );

  // zkemail-nr only extracts addresses when the body is checked, so do it here
  const [fromHeaderSeq, addrSeq] = getAddressHeaderSequence(headers, "from");
  const address = headers.subarray(Number(addrSeq.index), Number(addrSeq.index) + Number(addrSeq.length)).toString();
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
      challenge: opts.challenge ? scopeToField(`challenge:${opts.challenge}`) : "0",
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

/** Locate `t=<digits>` as its own tag inside the DKIM-Signature header ("; t=" or ";t="). */
function findTimestamp(headers: Buffer, seq: { index: string; length: string }) {
  const field = headers.subarray(Number(seq.index), Number(seq.index) + Number(seq.length)).toString("latin1");
  const m = /;( ?)t=(\d{9,12})(?=[; \r]|$)/.exec(field);
  if (!m) return { index: 0, value: undefined };
  return { index: Number(seq.index) + m.index + 1 + m[1].length, value: Number(m[2]) };
}
