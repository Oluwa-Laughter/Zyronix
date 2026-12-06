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

The [reference receipt](deployments/testnet.json) describes the 6 December 2026 run. It recorded Testnet certificate creation in ledger 6113683 and a passing policy verdict. RPC simulation estimated 36,326,476 instructions for the certification transaction. This figure is the RPC simulation allocation for that transaction.

## Read the certificate

```sh
npm ci
npm run build

export ZYRONIX_SOURCE_ACCOUNT=GBZDITC2XBS3TYV5JSBPEH6BGU5FQLXGD6FB3XBSGCODSDMKAH3CN3RS
CONTRACT=CDPGXINQQ3SI7INMMZ5PASATZO4TZZSEEMLUVJ3X6FO25X7HXID63OA7
CERT=ffe44b0d65fc6fd51a2660e3a17d252b0c6974ad287a6845bc6191b72276b3d8
POLICY=a29eac812802f250b87151d7db04b658d71b34e8a65ea7ae2f314763aa1ec8a5
npm run cli -- certificate "$CONTRACT" "$CERT"
npm run cli -- check "$CONTRACT" "$POLICY" "$CERT" "$ZYRONIX_SOURCE_ACCOUNT"
```

The read source is an account address. Simulation needs no secret or signed transaction. `npm run cli -- --help` lists the deployment, context and certification commands. The `context` command emits a quoted hexadecimal scalar for use with `zyronix-prover prove KEY WITNESS CONTEXT_HEX`. The resulting evaluation JSON is accepted by the `certify` command for the same contract, profile, subject and nonce.

## SDKs

- **Rust.** Add `zyronix-sdk` as a path or Git dependency and call `zyronix_sdk::ZyronixClient::new(&env, &contract)` from a Soroban contract. The generated client exposes fallible `try_*` methods.
- **TypeScript.** Build the workspace and import `ZyronixClient` from `sdk/typescript/src/index.ts` in source or `dist/sdk/typescript/src/index.js` in JavaScript. The `submit` helper simulates, signs with the transaction source and polls the result. For distinct profile owners or contract auth, use the operation builders and the Stellar SDK authorization flow.
- **Python.** Install with `python -m pip install ./sdk/python`. Create `ZyronixClient(contract, source)` for read methods. Write builders accept a Stellar SDK `Account` and return an unsigned transaction envelope for preparation, signing and submission.

Build the static explorer with `npm run explorer:build`. The `dist/explorer` directory can be served from any static HTTPS host.
