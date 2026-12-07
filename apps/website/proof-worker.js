import { callProver } from "./proof-wasm.js";

self.onmessage = async ({ data: { request, key } }) => {
  try {
    const response = await fetch(new URL("./prover.wasm", import.meta.url));
    if (!response.ok) throw new Error("The local proof engine is unavailable. Reload and try again.");
    const { instance } = await WebAssembly.instantiate(await response.arrayBuffer());
    if (request.operation !== "verify") {
      request.seed = Array.from(crypto.getRandomValues(new Uint8Array(32)));
    }
    self.postMessage({ value: callProver(instance.exports, request, key) });
  } catch (error) {
    self.postMessage({ error: error instanceof Error ? error.message : "The local proof did not complete." });
  }
};
