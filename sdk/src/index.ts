import { destroy as destroyProver } from "./proof.js";
import { destroyPass } from "./pass.js";
export { prove, verify, preload, decodePublicInputs } from "./proof.js";
export {
  enroll, provePass, verifyPass, passCommitment, passLeaf, decodePassInputs, MemberTree, EnrollmentLog,
  ENROLL_SCOPE, MEMBER_DEPTH,
} from "./pass.js";
export type { ZeroPass, PassProof, EnrollmentEntry } from "./pass.js";

/** Release every prover, verifier and hasher worker. */
export async function destroy() {
  await Promise.all([destroyProver(), destroyPass()]);
}
export type { ZeroProof, VerifyOptions, VerifiedClaim } from "./proof.js";
export { prepareEmailInputs, inspectEmail, newDeviceSecret } from "./inputs.js";
export type { Resolver, KeyBits, PrepareOptions, EmailInspection } from "./inputs.js";
export { hashDkimKey, buildSet, membership, leafHash, domainLimbs, destroyHasher, isActiveKey, KEY_GRACE_DAYS, REGISTRY_DEPTH } from "./registry.js";
export type { Registry, Organization, RegistryKey, RegistrySet, Category } from "./registry.js";
export { scopeToField } from "./scope.js";
