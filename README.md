# Zyronix Protocol

Zyronix verifies private benchmark results on Stellar. A Soroban contract verifies an Arkworks Groth16 proof over BN254 using Stellar's native curve operations. The contract issues a certificate for a Stellar address. Other contracts can check that certificate against a trust policy.

This first release candidate demonstrates a binary classifier with two unsigned 8-bit features and four private, labeled benchmark rows. The proof binds the number of correct predictions to registered commitments. Model parameters and benchmark rows stay with the prover. The evaluation score, subject, commitments and certification metadata are public.

## Stellar Testnet

The checked-in [deployment receipt](docs/deployments/testnet.json) records the contract, model, benchmark, profile, policy, certificate, WASM digest and transaction hashes. The test run submitted a valid proof, read back a score of 4 out of 4, and confirmed the policy passed. A simulation of the same proof with a score of 3 returned the contract's invalid-proof error.

- Contract `CDPGXINQQ3SI7INMMZ5PASATZO4TZZSEEMLUVJ3X6FO25X7HXID63OA7`
- [Public verification explorer](https://zyronix-verification-explorer.ovallinen3.chatgpt.site/)
- [Certification transaction](https://stellar.expert/explorer/testnet/tx/e0e823f143f1c6dc258d9fd34a2ca91174f25e8f254baa86e8dcc7c9882d0ed1)
- [Deployment and CLI instructions](docs/testnet.md)
- [Architecture and security boundaries](docs/architecture.md)
- [Technical whitepaper](docs/whitepaper.md)

## Build and test

Install Rust via rustup, Node.js 22.12 or later, and Python 3.10 or later. The repository pins the Rust toolchain, target and JavaScript dependencies.

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo build --locked --release --target wasm32v1-none -p zyronix-contract

npm ci
npm test
npm run explorer

python3 -m venv .venv
.venv/bin/python -m pip install ./sdk/python
.venv/bin/python -m unittest discover -s sdk/python/tests
```

## Workspaces

| Location | Role |
| --- | --- |
| [contracts/zyronix](contracts/zyronix) | Soroban registries, proof verifier, certificates and policies |
| [crates/prover](crates/prover) | Private benchmark circuit, Groth16 setup and proof generation |
| [crates/sdk](crates/sdk) | Typed Rust client for Soroban contract-to-contract calls |
| [sdk/typescript](sdk/typescript) | Stellar RPC reads, unsigned calls and single-source submission |
| [sdk/python](sdk/python) | Stellar RPC reads and unsigned Python transaction builders |
| [cli](cli) | Lookup, certification and Testnet demo CLI |
| [explorer](explorer) | Read-only Testnet certificate and policy explorer |

See [CONTRIBUTING.md](CONTRIBUTING.md) for onboarding and [SECURITY.md](SECURITY.md) for security reporting. Zyronix is distributed under the [Apache 2.0 license](LICENSE).
