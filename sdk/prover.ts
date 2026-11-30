import type {
  Fixture,
  LiveProofInputs,
  ProofRequest,
  ProofResult,
  ProverWorkerMessage,
} from "./types";

export function proveEmail(
  fixture: Fixture | LiveProofInputs,
  request: ProofRequest,
  progress: (text: string) => void,
  signal: AbortSignal,
): Promise<ProofResult> {
  if (signal.aborted) {
    return Promise.reject(new Error("Proof cancelled."));
  }

  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./prover.worker.ts", import.meta.url), {
      type: "module",
    });

    const stop = () => {
      worker.terminate();
      signal.removeEventListener("abort", abort);
    };
    const abort = () => {
      stop();
      reject(new Error("Proof cancelled."));
    };

    signal.addEventListener("abort", abort, { once: true });

    worker.onerror = () => {
      stop();
      reject(new Error("The proof worker failed. Check browser support."));
    };

    worker.onmessageerror = () => {
      stop();
      reject(new Error("The proof worker returned an unreadable message."));
    };

    worker.onmessage = (event: MessageEvent<ProverWorkerMessage>) => {
      const message = event.data;
      if ("status" in message) {
        progress(message.status);
      } else if ("error" in message) {
        stop();
        reject(new Error(message.error));
      } else if ("result" in message) {
        stop();
        resolve(message.result);
      }
    };

    worker.postMessage({ fixture, request });
  });
}
