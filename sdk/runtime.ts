import init, {
  checkCredential,
  evidenceStatement,
  evidenceWitness,
  ownershipContext,
} from "./runtime/email_poc_runtime";
import type { EvidenceRuntime } from "./client";

/**
 * The shared Rust runtime compiled to WebAssembly. Pass the `.wasm` bytes in Node or Bun;
 * browsers may omit them to fetch `email_poc_runtime_bg.wasm` next to the module.
 */
export async function wasmRuntime(wasm?: BufferSource): Promise<EvidenceRuntime> {
  await init(wasm ? { module_or_path: wasm } : undefined);
  return {
    evidenceWitness: async (request) => JSON.parse(evidenceWitness(JSON.stringify(request))),
    evidenceStatement: async (proof) => JSON.parse(evidenceStatement(JSON.stringify(proof))),
    ownershipContext: async ({ deployment, operation, issuerSchemaId, evidenceDigest }) =>
      ownershipContext(deployment, operation, String(issuerSchemaId), evidenceDigest),
    checkCredential: async (input) => JSON.parse(checkCredential(JSON.stringify(input))),
  };
}
