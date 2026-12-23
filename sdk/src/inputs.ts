import { DkimVerifier } from "@zk-email/helpers/dist/dkim/dkim-verifier.js";
import { writeToStream } from "@zk-email/helpers/dist/dkim/tools.js";
import { resolveDNSHTTP } from "@zk-email/helpers/dist/dkim/dns-over-http.js";
import { generateEmailVerifierInputsFromDKIMResult } from "@zk-email/zkemail-nr";
import { getAddressHeaderSequence } from "@zk-email/zkemail-nr/dist/utils.js";
import forge from "node-forge";
import { scopeToField } from "./scope.js";

export const MAX_HEADER_LENGTH = 1024;

/** DNS TXT resolver, mailauth-compatible: (name, "TXT") => records (chunked or joined) */
export type Resolver = (name: string, type: string) => Promise<string[] | string[][]>;

export type KeyBits = 1024 | 2048;

export type StudentCircuitInput = Record<string, unknown> & { scope: string; at_index: string };

export interface PreparedEmail {
  inputs: StudentCircuitInput;
  keyBits: KeyBits;
  domain: string;
  selector: string;
}

/**
 * Verify the DKIM signature locally and build circuit inputs.
 * Everything here runs on the user's device; the raw email never leaves it.
 */
export async function prepareStudentInputs(
  rawEmail: string | Buffer,
  scope: string,
  resolver: Resolver = resolveDNSHTTP as Resolver,
): Promise<PreparedEmail> {
  const verifier = new DkimVerifier({ resolver, skipBodyHash: true });
  await writeToStream(verifier, Buffer.from(rawEmail) as any);

  if (verifier.headerFrom.length !== 1) throw new Error("Email must have exactly one From address");
  const fromDomain = verifier.headerFrom[0].split("@")[1]?.toLowerCase();
  const result = verifier.results.find((r: any) => r.signingDomain?.toLowerCase() === fromDomain);
  if (!result) throw new Error(`No DKIM signature from ${fromDomain}`);
  if (result.status.result !== "pass") throw new Error(`DKIM verification failed: ${result.status.comment}`);
  const keyBits = result.modulusLength;
  if (keyBits !== 1024 && keyBits !== 2048) throw new Error(`Unsupported DKIM key size: ${keyBits}`);

  const headers: Buffer = result.status.signature_header;
  if (headers.length > MAX_HEADER_LENGTH - 64) {
    throw new Error(`Signed header too long (${headers.length} bytes, max ${MAX_HEADER_LENGTH - 64})`);
  }

  const publicKey = forge.pki.publicKeyFromPem(result.publicKey.toString());
  const base = generateEmailVerifierInputsFromDKIMResult(
    {
      headers,
      body: Buffer.alloc(0),
      bodyHash: "",
      signingDomain: result.signingDomain,
      publicKey: BigInt(publicKey.n.toString()),
      signature: BigInt(`0x${Buffer.from(result.signature, "base64").toString("hex")}`),
      selector: result.selector,
      algo: result.algo,
      format: result.format,
      modulusLength: result.modulusLength,
    },
    { ignoreBodyHashCheck: true, maxHeadersLength: MAX_HEADER_LENGTH },
  );

  // zkemail-nr only extracts addresses when the body is checked, so do it here
  const [fromHeaderSeq, addrSeq] = getAddressHeaderSequence(headers, "from");
  const address = headers.subarray(Number(addrSeq.index), Number(addrSeq.index) + Number(addrSeq.length)).toString();
  const at = address.indexOf("@");
  if (at <= 0 || address.indexOf("@", at + 1) !== -1) throw new Error("Malformed From address");

  return {
    inputs: {
      header: base.header,
      pubkey: base.pubkey,
      signature: base.signature,
      from_header_sequence: fromHeaderSeq,
      from_address_sequence: addrSeq,
      at_index: String(at),
      scope: scopeToField(scope),
    },
    keyBits,
    domain: fromDomain,
    selector: result.selector,
  };
}
