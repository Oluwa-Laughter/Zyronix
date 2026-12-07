import { strict as assert } from "node:assert";
import { test } from "node:test";
import { Keypair, StrKey, scValToNative, xdr } from "@stellar/stellar-sdk";
import {
  FR_MODULUS, ZyronixClient, fieldHex, id, keyValue, proofValue, scalar,
} from "../../../dist/sdk/typescript/src/index.js";

test("field and ID encoding reject noncanonical or malformed values", () => {
  const field = fieldHex(FR_MODULUS - 1n);
  assert.equal(scValToNative(scalar(field)), FR_MODULUS - 1n);
  assert.throws(() => scalar(FR_MODULUS.toString(16)), /Non-canonical/);
  assert.throws(() => fieldHex(-1n), /Non-canonical/);
  assert.throws(() => id("zz".repeat(32)), /hexadecimal/);
  assert.throws(() => id("aa".repeat(31)), /hexadecimal/);
});

test("CAP-0074 points occupy fixed widths and key includes six IC entries", () => {
  const a = "11".repeat(64);
  const b = "22".repeat(128);
  const c = "33".repeat(64);
  const proof = xdr.ScVal.fromXDR(proofValue({ c, a, b }).toXDR());
  assert.deepEqual(scValToNative(proof).a, new Uint8Array(64).fill(0x11));
  assert.deepEqual(scValToNative(proof).b, new Uint8Array(128).fill(0x22));
  assert.throws(() => proofValue({ a, b: a, c }), /128 bytes/);
  assert.equal(scValToNative(keyValue({ alpha: a, beta: b, gamma: b, delta: b, ic: Array(6).fill(c) })).ic.length, 6);
  assert.throws(() => keyValue({ alpha: a, beta: b, gamma: b, delta: b, ic: [] }), /six/);
});

test("certificate operation passes the subject, scalar and nonce in spec order", () => {
  const source = Keypair.fromRawEd25519Seed(new Uint8Array(32)).publicKey();
  const contract = StrKey.encodeContract(new Uint8Array(32));
  const client = new ZyronixClient(contract, source);
  const op = client.certify("01".repeat(32), source, "02".repeat(32), {
    score: 4, evidence: "00".repeat(32),
    proof: { a: "11".repeat(64), b: "22".repeat(128), c: "33".repeat(64) },
  });
  const args = op.body.invokeHostFunctionOp.hostFunction.invokeContract.args.map(scValToNative);
  assert.deepEqual(args[0], new Uint8Array(32).fill(1));
  assert.equal(args[1], source);
  assert.equal(args[2], 4);
  assert.equal(args[3], 0n);
  assert.deepEqual(args[4], new Uint8Array(32).fill(2));
});
