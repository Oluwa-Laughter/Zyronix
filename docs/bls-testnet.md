# Live Core V2 BLS12-381 Testnet exercise

On 8 December 2026, the repository's earlier merged BLS issuer and separate capability consumer were built on LAUGHTER (Rust 1.97.1, SDK 25.3.2, wasm32v1-none) and deployed using a freshly generated faucet-funded Testnet account. The account was used only in memory. No owner's signing credentials were used. The earlier issuer rejects Mainnet; the subsequently merged challenge source narrows registry mutations to exact Testnet. These are historical observations of the earlier deployed source, not a claim that the newest contract is deployed.

- Source: [c0f9b2c](https://github.com/Zyronix-protocol/Zyronix/commit/c0f9b2c248a5a867146b4d417e8ca4edbbd07f88)
- Public [receipt](deployments/bls-testnet.json)
- Public [proof fixture](../tools/verify/fixtures/bls-atlas16/vector.json)
- [Certification transaction](https://stellar.expert/explorer/testnet/tx/e8da6aa02dafe9d120858a6ac88f7f19fb2f8845aa238ec48471bb773ef28989)
- [Consumer submission](https://stellar.expert/explorer/testnet/tx/1ef5f3d3307060a2f265c2acf0b6e091eff6dd1b96044063a8bbbe01341eae4f)
- [Revocation](https://stellar.expert/explorer/testnet/tx/2c9e57d5d1072ea2178326b0104e2fde5267ab64275b7eeb577a3e435a422b56)

The sample proves a public minimum of 12 correct evaluations over 16 private ordered synthetic rows, not an exact count. The verifier checks native BLS Groth16 proof validity under an admitted development key. The consumer pins issuer and policy at construction, then checks the intended subject's current policy before recording an action digest. It does not claim runtime inference. The live run denied an altered metric, duplicate certificate, wrong subject, duplicate action and post-revocation authorization. The certificate was deliberately revoked. A historical submission receipt remains historical.

| Operation | Observed ledger | Simulated instructions | Prepared maximum fee (stroops) |
|---|---:|---:|---:|
| upload | 6139762 | 28650820 | 66224796 |
| deploy | 6139763 | 1090052 | 56418 |
| admit | 6139764 | 10299667 | 559096 |
| certify | 6139769 | 67925472 | 159831 |
| publish_policy | 6139770 | 1010633 | 74699 |
| gate_upload | 6139771 | 8632107 | 20868552 |
| gate_deploy | 6139772 | 828145 | 76770 |
| gate_submit | 6139773 | 1735248 | 80822 |
| revoke | 6139774 | 822637 | 8882 |

The receipt records simulated resource demand and prepared fee ceilings, not actual charged fees. Testnet XLM is faucet currency. The first attempt stopped at a conservative 2 XLM fee cap before sending a transaction. The completed attempt bounded uploads at 500 Testnet XLM and other calls at 50 Testnet XLM, and did not use real funds. Actual prepared upload fee was approximately 6.62 Testnet XLM for the issuer. The release WASM sizes observed were 32764 and 8951 bytes. The independent Python verifier accepted the public vector after the live run.

## Reproduce (explicit network write)

Install the repository Node dependencies from root using npm ci --ignore-scripts. Then cd experiments/bls12-381 and build:

    cargo build --locked --release --target wasm32v1-none --lib
    cargo build --locked --release --target wasm32v1-none -p zyronix-capability-gate
    cargo build --locked -p zyronix-bls-prover
    ZYRONIX_GATE_WASM="$PWD/target/wasm32v1-none/release/zyronix_capability_gate.wasm" node testnet-demo.mjs target/wasm32v1-none/release/zyronix_bls_experiment.wasm target/debug/zyronix-bls-prover /tmp/new-zyronix-demo SOURCE_COMMIT

Choose a new private working directory, and replace SOURCE_COMMIT with the exact verified 40-character build-source revision. The script checks the RPC passphrase, creates an ephemeral faucet signer, simulates and bounds fees, then submits Testnet transactions. It does not store the signer. It writes a development proving key and synthetic witness locally under mode 0600; do not publish those files. Remove them after verifying the public output. The public key digest is not proof of ceremony correctness. The earlier deployed version can be reproduced from the recorded source revision; current code may produce different WASM.

    python3 -m pip install -r requirements.txt
    python3 verify.py /tmp/new-zyronix-demo/vector.json atlas16-bls12-381-threshold-v1

No independent security audit, reviewed setup, production certification, Mainnet deployment, or guarantee that Testnet state remains available. Testnet resets and archival can make historical records unavailable.
