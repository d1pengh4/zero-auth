import { DkimVerifier } from "@zk-email/helpers/dist/dkim/dkim-verifier.js";
import { writeToStream } from "@zk-email/helpers/dist/dkim/tools.js";
import { resolveDNSHTTP } from "@zk-email/helpers/dist/dkim/dns-over-http.js";
import { generateEmailVerifierInputsFromDKIMResult } from "@zk-email/zkemail-nr";
import { getAddressHeaderSequence, getHeaderSequence } from "@zk-email/zkemail-nr/dist/utils.js";
import forge from "node-forge";
import { scopeToField } from "./scope.js";
import { hashDkimKey, membership, type RegistrySet } from "./registry.js";

export const MAX_HEADER_LENGTH = 768;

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
}

export interface PreparedEmail {
  inputs: EmailCircuitInput;
  keyBits: KeyBits;
  domain: string;
  selector: string;
  /** DKIM t= value, if the signer set one */
  signedAt?: number;
}

/**
 * Verify the DKIM signature locally and build circuit inputs.
 * Everything here runs on the user's device; the raw email never leaves it.
 */
export async function prepareEmailInputs(rawEmail: string | Uint8Array, opts: PrepareOptions): Promise<PreparedEmail> {
  const verifier = new DkimVerifier({ resolver: opts.resolver ?? (resolveDNSHTTP as Resolver), skipBodyHash: true });
  await writeToStream(verifier, Buffer.from(rawEmail as any) as any);

  if (verifier.headerFrom.length !== 1) throw new Error("Email must have exactly one From address");
  const fromDomain = verifier.headerFrom[0].split("@")[1]?.toLowerCase();
  const result = verifier.results.find((r: any) => r.signingDomain?.toLowerCase() === fromDomain);
  if (!result) throw new Error(`No DKIM signature from ${fromDomain}`);
  if (result.status.result !== "pass") throw new Error(`DKIM verification failed: ${result.status.comment}`);
  const keyBits = result.modulusLength;
  if (keyBits !== 1024 && keyBits !== 2048) throw new Error(`Unsupported DKIM key size: ${keyBits}`);

  const headers: Buffer = result.status.signature_header;
  // the circuit parses canonicalized header names ("from:"), which only relaxed canonicalization produces
  const dkimField = /(?:^|\r\n)dkim-signature:([^\r]*)$/.exec(headers.toString("latin1"))?.[1] ?? "";
  if (!/(?:^|;)\s*c=relaxed/.test(dkimField)) {
    throw new Error("This mail server signs with simple header canonicalization, which is not supported yet");
  }
  // SHA-256 padding needs 9 bytes; keep the subject short if a mail server signs many headers
  if (headers.length + 9 > MAX_HEADER_LENGTH) {
    throw new Error(`Signed header too long (${headers.length} bytes, max ${MAX_HEADER_LENGTH - 9}); resend with a short subject`);
  }

  const publicKeyPem = result.publicKey.toString();
  const { keyHash } = await hashDkimKey(publicKeyPem);
  const member = membership(opts.set, fromDomain, keyBits, keyHash);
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
    { ignoreBodyHashCheck: true, maxHeadersLength: MAX_HEADER_LENGTH },
  );

  // zkemail-nr only extracts addresses when the body is checked, so do it here
  const [fromHeaderSeq, addrSeq] = getAddressHeaderSequence(headers, "from");
  const address = headers.subarray(Number(addrSeq.index), Number(addrSeq.index) + Number(addrSeq.length)).toString();
  const at = address.indexOf("@");
  if (at <= 0 || address.indexOf("@", at + 1) !== -1) throw new Error("Malformed From address");

  const dkimSeq = getHeaderSequence(headers, "dkim-signature");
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
