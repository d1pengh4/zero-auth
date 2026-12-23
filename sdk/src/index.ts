export { prove, verify, preload, decodePublicInputs, destroy } from "./proof.js";
export type { ZeroProof, VerifyOptions, VerifiedClaim } from "./proof.js";
export { prepareEmailInputs, inspectEmail, newDeviceSecret } from "./inputs.js";
export type { Resolver, KeyBits, PrepareOptions, EmailInspection } from "./inputs.js";
export { hashDkimKey, buildSet, membership, leafHash, domainLimbs, destroyHasher, isActiveKey, KEY_GRACE_DAYS, REGISTRY_DEPTH } from "./registry.js";
export type { Registry, Organization, RegistryKey, RegistrySet, Category } from "./registry.js";
export { scopeToField } from "./scope.js";
