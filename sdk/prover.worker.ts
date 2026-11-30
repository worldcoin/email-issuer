import { Noir } from "@noir-lang/noir_js";
import { decompressWitnessStack } from "@noir-lang/acvm_js";
import init, { EmailProver, startProofThreads, testInputs } from "./runtime/email_poc_runtime";
import {
  circuitRequest,
  isLiveCredential,
  type Fixture,
  type LiveProofInputs,
  type ProofRequest,
  type ProverWorkerMessage,
} from "./types";

const utf8Decoder = new TextDecoder();
let runtimeReady: Promise<void> | undefined;

function post(message: ProverWorkerMessage) {
  self.postMessage(message);
}

function ensureRuntime(): Promise<void> {
  runtimeReady ??= (async () => {
    await init();
    const threads = Math.min(navigator.hardwareConcurrency || 2, 4);
    await startProofThreads(threads);
  })().catch((error) => {
    runtimeReady = undefined;
    throw error;
  });
  return runtimeReady;
}

self.onmessage = async (
  event: MessageEvent<{ request: ProofRequest; fixture: Fixture | LiveProofInputs }>,
) => {
  let prover: EmailProver | undefined;
  try {
    await ensureRuntime();

    const keyUrl = isLiveCredential(event.data.fixture)
      ? "/email-poc/live-email.pkp"
      : "/email-poc/email.pkp";
    const response = await fetch(keyUrl);
    if (!response.ok) {
      throw new Error("The proof key could not be loaded.");
    }

    prover = new EmailProver(new Uint8Array(await response.arrayBuffer()));
    const circuit = JSON.parse(utf8Decoder.decode(prover.getCircuit()));
    const noir = new Noir(circuit);

    const request = circuitRequest(event.data.request, event.data.fixture.email);
    const inputs = JSON.parse(
      testInputs(JSON.stringify(request), JSON.stringify(event.data.fixture)),
    );

    const started = performance.now();
    post({ status: "Checking the credential…" });
    const { witness } = await noir.execute(inputs);

    post({ status: "Creating the private proof…" });
    const stack = decompressWitnessStack(witness);
    const firstFrame = stack[0];
    if (!firstFrame) {
      throw new Error("The circuit produced an empty witness stack.");
    }
    const proofBytes = prover.proveBytes(firstFrame.witness);

    post({
      result: {
        proof: utf8Decoder.decode(proofBytes),
        durationMs: Math.round(performance.now() - started),
        bytes: proofBytes.byteLength,
      },
    });
  } catch (error) {
    post({ error: error instanceof Error ? error.message : String(error) });
  } finally {
    prover?.free();
  }
};
