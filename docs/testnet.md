# Stellar Testnet

## Reproduce the deployment

Use a funded Testnet account for the demonstration. A Stellar CLI Testnet identity can be funded through Friendbot. Load its secret into the environment without writing it to your shell history.

```sh
stellar keys generate zyronix-testnet --network testnet --fund
export ZYRONIX_SOURCE_SECRET="$(stellar keys secret zyronix-testnet)"
./scripts/testnet-demo.sh
unset ZYRONIX_SOURCE_SECRET
```

The script builds the WASM and prover, runs a fresh local setup, generates a synthetic witness with random salts, submits the deployment transactions, rejects an altered-score simulation, submits the original proof and checks the policy. It writes the public receipt and private witness/setup artifacts into a new `artifacts/testnet.*` directory with owner-only permissions. Archive only the receipt when publishing deployment evidence. Each run generates fresh addresses, commitments, keys and transaction hashes.

Set `ZYRONIX_RPC_URL` to select another Testnet endpoint. For supported Node releases on a proxy-managed network, set `NODE_USE_ENV_PROXY=1` to use configured proxy and CA settings. Testnet resets and state archival can make past records unavailable.

The [reference receipt](deployments/testnet.json) describes the 7 December 2026 Testnet run. It recorded Testnet certificate creation in ledger 6126228 and a passing policy verdict. RPC simulation estimated 36,368,766 instructions for the certification transaction. This figure is the RPC simulation allocation for that transaction.

The [policy gate receipt](deployments/policy-gate.json) records a second Soroban contract using the Rust SDK to check this deployment. A live simulation returned true for the certificate subject and false for a different address. Build the gate with `cargo build --locked --release --target wasm32v1-none -p zyronix-sdk --example policy_gate`. Its constructor accepts the verifier contract address and the policy ID.

## Read the certificate

```sh
npm ci
npm run build

export ZYRONIX_SOURCE_ACCOUNT=GBZDITC2XBS3TYV5JSBPEH6BGU5FQLXGD6FB3XBSGCODSDMKAH3CN3RS
CONTRACT=CCI4WYGO5RZUI2XVN4UMUMEHVIUIXJBUGMZNX432SIDQQVUE7UHVBMXE
CERT=c66b5e9717c6f7a37a808d192bf9f183c86eb92e8ea047a40bb36f6a754aa750
POLICY=72fac3e3bb3d80be86bba53fd86a95d46b71341ad9548d90e451417b4a5c9437
npm run cli -- certificate "$CONTRACT" "$CERT"
npm run cli -- check "$CONTRACT" "$POLICY" "$CERT" "$ZYRONIX_SOURCE_ACCOUNT"
```

The read source is an account address. Simulation needs no secret or signed transaction. `npm run cli -- --help` lists the deployment, context and certification commands. The `context` command emits a quoted hexadecimal scalar for use with `zyronix-prover prove KEY WITNESS CONTEXT_HEX`. The resulting evaluation JSON is accepted by the `certify` command for the same contract, profile, subject and nonce.

## SDKs

- **Rust.** Add `zyronix-sdk` as a path or Git dependency and call `zyronix_sdk::ZyronixClient::new(&env, &contract)` from a Soroban contract. The generated client exposes fallible `try_*` methods.
- **TypeScript.** Build the workspace and import `ZyronixClient` from `sdk/typescript/src/index.ts` in source or `dist/sdk/typescript/src/index.js` in JavaScript. The `submit` helper simulates, signs with the transaction source and polls the result. For distinct profile owners or contract auth, use the operation builders and the Stellar SDK authorization flow.
- **Python.** Install with `python -m pip install ./sdk/python`. Create `ZyronixClient(contract, source)` for read methods. Write builders accept a Stellar SDK `Account` and return an unsigned transaction envelope for preparation, signing and submission.

Build the static explorer with `npm run explorer:build`. The `dist/explorer` directory can be served from any static HTTPS host.

The [governance receipt](deployments/governance-testnet.json) records a handover, rejection of its replay and return to the original administrator. Policy version 1 authorized the recorded subject while the mutable head at version 2 denied it. Version 3 restored the demo policy. [Previous verifier receipt](deployments/testnet-v1.json) · [Previous gate receipt](deployments/policy-gate-v1.json)
