/* tslint:disable */
/* eslint-disable */

export class EmailProver {
    free(): void;
    [Symbol.dispose](): void;
    getCircuit(): Uint8Array;
    constructor(key: Uint8Array | number[]);
    proveBytes(witness: any): Uint8Array;
}

/**
 * WASM bindings for proof generation. Consumed after `proveBytes`/`proveJs`.
 */
export class Prover {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Returns circuit JSON for `@noir-lang/noir_js`.
     *
     * ```js
     * const prover = new Prover(pkpBytes);
     * const circuitJson = JSON.parse(new TextDecoder().decode(prover.getCircuit()));
     * const noir = new Noir(circuitJson);
     * ```
     */
    getCircuit(): Uint8Array;
    getNumConstraints(): number;
    getNumWitnesses(): number;
    constructor(prover_data: Uint8Array | number[]);
    /**
     * `witness_map`: JS `Map<number, string>` or plain object `{ "0": "0xhex…"
     * }`.
     */
    proveBytes(witness_map: any): Uint8Array;
    proveJs(witness_map: any): any;
}

/**
 * WASM bindings for proof verification. Reusable across multiple proofs.
 */
export class Verifier {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Creates a new verifier from a `.pkv` verifier artifact.
     */
    constructor(verifier_data: Uint8Array | number[]);
    /**
     * Verifies a proof provided as JSON bytes. The verifier is **not**
     * consumed.
     */
    verifyBytes(proof_json: Uint8Array | number[]): void;
    /**
     * Verifies a proof provided as a JavaScript object. The verifier is
     * **not** consumed.
     */
    verifyJs(proof: any): void;
}

/**
 * Checks a returned credential against the opening the holder keeps.
 */
export function checkCredential(expected: string): string;

/**
 * Decodes an evidence proof's public statement and computes its evidence digest.
 */
export function evidenceStatement(proof: string): string;

/**
 * Builds the `proof/evidence` witness and expected statement. The result holds the token and
 * the salt; keep it on the device.
 */
export function evidenceWitness(request: string): string;

export function initPanicHook(): void;

export function initThreadPool(num_threads: number): Promise<any>;

/**
 * WIP-103 context the issuer must return for this evidence digest (64 lowercase hex digits).
 */
export function ownershipContext(deployment: string, operation: string, issuer_schema_id: string, evidence_digest: string): string;

export function startProofThreads(threads: number): Promise<any>;

export function testInputs(request: string, data: string): string;

export class wbg_rayon_PoolBuilder {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    build(): void;
    numThreads(): number;
    receiver(): number;
}

export function wbg_rayon_start_worker(receiver: number): void;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly __wbg_emailprover_free: (a: number, b: number) => void;
    readonly __wbg_prover_free: (a: number, b: number) => void;
    readonly __wbg_verifier_free: (a: number, b: number) => void;
    readonly __wbg_wbg_rayon_poolbuilder_free: (a: number, b: number) => void;
    readonly checkCredential: (a: number, b: number) => [number, number, number, number];
    readonly emailprover_getCircuit: (a: number) => [number, number, number, number];
    readonly emailprover_new: (a: number, b: number) => [number, number, number];
    readonly emailprover_proveBytes: (a: number, b: number) => [number, number, number, number];
    readonly evidenceStatement: (a: number, b: number) => [number, number, number, number];
    readonly evidenceWitness: (a: number, b: number) => [number, number, number, number];
    readonly initPanicHook: () => void;
    readonly initThreadPool: (a: number) => number;
    readonly ownershipContext: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly prover_getCircuit: (a: number) => [number, number, number, number];
    readonly prover_getNumConstraints: (a: number) => [number, number, number];
    readonly prover_getNumWitnesses: (a: number) => [number, number, number];
    readonly prover_new: (a: number, b: number) => [number, number, number];
    readonly prover_proveBytes: (a: number, b: number) => [number, number, number, number];
    readonly prover_proveJs: (a: number, b: number) => [number, number, number];
    readonly startProofThreads: (a: number) => number;
    readonly testInputs: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly verifier_new: (a: number, b: number) => [number, number, number];
    readonly verifier_verifyBytes: (a: number, b: number, c: number) => [number, number];
    readonly verifier_verifyJs: (a: number, b: number) => [number, number];
    readonly wbg_rayon_poolbuilder_build: (a: number) => void;
    readonly wbg_rayon_poolbuilder_numThreads: (a: number) => number;
    readonly wbg_rayon_poolbuilder_receiver: (a: number) => number;
    readonly wbg_rayon_start_worker: (a: number) => void;
    readonly wasm_bindgen_7a0cb6651925dc24___convert__closures_____invoke___js_sys_5632a942b79d1bd0___Function_fn_wasm_bindgen_7a0cb6651925dc24___JsValue_____wasm_bindgen_7a0cb6651925dc24___sys__Undefined___js_sys_5632a942b79d1bd0___Function_fn_wasm_bindgen_7a0cb6651925dc24___JsValue_____wasm_bindgen_7a0cb6651925dc24___sys__Undefined_______true_: (a: number, b: number, c: number, d: number) => void;
    readonly memory: WebAssembly.Memory;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __wbindgen_thread_destroy: (a?: number, b?: number, c?: number) => void;
    readonly __wbindgen_start: (a: number) => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput, memory?: WebAssembly.Memory, thread_stack_size?: number }} module - Passing `SyncInitInput` directly is deprecated.
 * @param {WebAssembly.Memory} memory - Deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput, memory?: WebAssembly.Memory, thread_stack_size?: number } | SyncInitInput, memory?: WebAssembly.Memory): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput>, memory?: WebAssembly.Memory, thread_stack_size?: number }} module_or_path - Passing `InitInput` directly is deprecated.
 * @param {WebAssembly.Memory} memory - Deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput>, memory?: WebAssembly.Memory, thread_stack_size?: number } | InitInput | Promise<InitInput>, memory?: WebAssembly.Memory): Promise<InitOutput>;
