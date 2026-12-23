export { proveStudent, verifyStudent, decodePublicInputs, destroy } from "./proof.js";
export type { StudentProof, VerifiedStudent } from "./proof.js";
export { prepareStudentInputs } from "./inputs.js";
export type { Resolver } from "./inputs.js";
export { hashDkimKey, findUniversity } from "./registry.js";
export type { Registry, University, RegistryKey } from "./registry.js";
export { scopeToField } from "./scope.js";
