import { createHash, randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { Address, Keypair, Networks, Operation, StrKey, rpc, scValToNative } from "@stellar/stellar-sdk";
import {
  address, hex, submit, TESTNET_RPC, ZyronixClient,
} from "../sdk/typescript/src/index.js";
import type { Evaluation, VerifyingKey } from "../sdk/typescript/src/index.js";

function file<T>(path: string): T {
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

function print(value: unknown) {
  console.log(JSON.stringify(value, null, 2));
}

const usage = `zyronix CLI
  deploy WASM
  demo WASM PROVER WORK_DIRECTORY [CIRCUIT_SOURCE]
  context CONTRACT PROFILE SUBJECT NONCE
  certificate CONTRACT CERTIFICATE
  policy CONTRACT POLICY
  check CONTRACT POLICY CERTIFICATE SUBJECT
  certify CONTRACT PROFILE NONCE EVALUATION_JSON
Writes require ZYRONIX_SOURCE_SECRET. Reads require ZYRONIX_SOURCE_ACCOUNT or the secret.
ZYRONIX_RPC_URL and ZYRONIX_NETWORK_PASSPHRASE default to Stellar Testnet.`;

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === "--help" || command === "help") {
    console.log(usage);
    return;
  }

  const server = new rpc.Server(process.env.ZYRONIX_RPC_URL ?? TESTNET_RPC);
  const network = process.env.ZYRONIX_NETWORK_PASSPHRASE ?? Networks.TESTNET;
  const secret = process.env.ZYRONIX_SOURCE_SECRET;
  const signer = secret ? Keypair.fromSecret(secret) : undefined;
  const source = signer?.publicKey() ?? process.env.ZYRONIX_SOURCE_ACCOUNT;
  if (!source || !StrKey.isValidEd25519PublicKey(source)) {
    throw new Error("Set ZYRONIX_SOURCE_ACCOUNT or ZYRONIX_SOURCE_SECRET");
  }

  async function deploy(wasmPath: string, signingKey: Keypair) {
    const wasm = readFileSync(wasmPath);
    const hash = createHash("sha256").update(wasm).digest();
    const uploaded = await submit(server, Operation.uploadContractWasm({ wasm }), signingKey, network);
    if (!uploaded.value || hex(scValToNative(uploaded.value)) !== hex(hash)) throw new Error("Uploaded hash mismatch");
    const deployed = await submit(server, Operation.createCustomContract({
      wasmHash: hash, address: Address.fromString(source!), constructorArgs: [address(source!)],
    }), signingKey, network);
    if (!deployed.value) throw new Error("Deployment did not return a contract address");
    return {
      wasm_sha256: hex(hash),
      contract: scValToNative(deployed.value) as string,
      upload: receipt(uploaded),
      deploy: receipt(deployed),
    };
  }

  if (command === "deploy" && args.length === 1 && signer) {
    print(await deploy(args[0], signer));
    return;
  }

  if (command === "demo" && (args.length === 3 || args.length === 4) && signer) {
    if (network !== Networks.TESTNET) throw new Error("The demo workflow is restricted to Stellar Testnet");
    const [wasm, prover, work, circuitPath = "crates/prover/src/lib.rs"] = args;
    const pk = `${work}/proving-key.secret`;
    const witness = `${work}/witness.secret`;
    const run = (...params: string[]) => execFileSync(prover, params, { encoding: "utf8" });
    const key = JSON.parse(run("setup", pk)) as VerifyingKey;
    run("demo-witness", witness);
    const commitments = JSON.parse(run("commitments", witness));
    const deployment = await deploy(wasm, signer);
    const client = new ZyronixClient(deployment.contract, source, server, network);
    const send = (operation: ReturnType<typeof client.revoke>) => submit(server, operation, signer, network);
    const getId = (result: Awaited<ReturnType<typeof send>>) => {
      if (!result.value) throw new Error("Expected an identifier in transaction result");
      return hex(scValToNative(result.value));
    };
    const model = await send(client.registerArtifact("model", { owner: source, commitment: commitments.model_commitment }));
    const benchmark = await send(client.registerArtifact("benchmark", { owner: source, commitment: commitments.benchmark_commitment }));
    const profileId = randomBytes(32).toString("hex");
    const circuit = createHash("sha256").update(readFileSync(circuitPath)).digest("hex");
    const profile = await send(client.registerProfile(profileId, {
      model: getId(model), benchmark: getId(benchmark), circuit, key,
    }));
    const policyId = randomBytes(32).toString("hex");
    const policy = await send(client.setPolicy(policyId, {
      profile: profileId, min_score: 4, max_age_ledgers: 120_000, active: true,
    }));
    const nonce = randomBytes(32).toString("hex");
    const context = await client.context(profileId, source, nonce);
    const evaluation = JSON.parse(run("prove", pk, witness, context)) as Evaluation;
    if (evaluation.score !== 4) throw new Error("Expected the demo classifier to get all four rows correct");
    try {
      await send(client.certify(profileId, source, nonce, { ...evaluation, score: 3 }));
      throw new Error("Altered score unexpectedly passed");
    } catch (error) {
      if (!(error instanceof Error) || !/Error\(Contract, #6\)/.test(error.message)) throw error;
    }
    const certified = await send(client.certify(profileId, source, nonce, evaluation));
    const certificate = getId(certified);
    const stored = await client.certificate(certificate);
    const satisfied = await client.satisfies(policyId, certificate, source);
    if (!stored || stored.score !== 4 || !satisfied) throw new Error("Testnet certificate or policy check failed");

    print({
      network: "testnet", rpc: server.serverURL.toString(), source, ...deployment,
      model: getId(model), benchmark: getId(benchmark), profile: profileId, policy: policyId,
      certificate, circuit, nonce, stored, altered_score_rejected: true, satisfied,
      transactions: {
        model: receipt(model), benchmark: receipt(benchmark), profile: receipt(profile),
        policy: receipt(policy), certify: receipt(certified),
      },
    });
    return;
  }

  const [contract, first, second, third] = args;
  if (!contract) throw new Error(usage);
  const client = new ZyronixClient(contract, source, server, network);
  if (command === "context" && args.length === 4) print(await client.context(first, second, third));
  else if (command === "certificate" && args.length === 2) print(await client.certificate(first));
  else if (command === "policy" && args.length === 2) print(await client.policy(first));
  else if (command === "check" && args.length === 4) print({ satisfied: await client.satisfies(first, second, third) });
  else if (command === "certify" && args.length === 4 && signer) {
    const evaluation = file<Evaluation>(third);
    const context = await client.context(first, source, second);
    if (context !== evaluation.context.toLowerCase()) throw new Error("Evaluation context does not match");
    const result = await submit(server, client.certify(first, source, second, evaluation), signer, network);
    print({ ...receipt(result), certificate: result.value ? hex(scValToNative(result.value)) : null });
  } else throw new Error(usage);
}

function receipt(result: Awaited<ReturnType<typeof submit>>) {
  return { hash: result.hash, ledger: result.ledger, simulated_instructions: result.instructions };
}

main().catch((error: Error) => {
  console.error(`zyronix: ${error.message}`);
  process.exitCode = 1;
});
