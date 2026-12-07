const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function callProver(wasm, request, key = new Uint8Array()) {
  const bytes = encoder.encode(JSON.stringify(request));
  if (!wasm.allocate_inputs(bytes.length, key.length)) throw new Error("Proof files exceed the supported size.");
  new Uint8Array(wasm.memory.buffer, wasm.request_ptr(), bytes.length).set(bytes);
  if (key.length) new Uint8Array(wasm.memory.buffer, wasm.key_ptr(), key.length).set(key);
  wasm.execute();
  const output = new Uint8Array(wasm.memory.buffer, wasm.result_ptr(), wasm.result_len());
  const answer = JSON.parse(decoder.decode(output));
  if (answer.error) throw new Error(answer.error);
  return answer.value;
}
