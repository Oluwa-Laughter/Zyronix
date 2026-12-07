# Zyronix Protocol

<img src="assets/brand/zyronix.webp" width="160" height="160" alt="Zyronix approved folded-Z logo">

**Private Intelligence. Public Proof.**

[Product](PRODUCT.md) · [Roadmap](ROADMAP.md) · [Architecture](ARCHITECTURE.md) · [Development status](docs/DEVELOPMENT_STATUS.md) · [Brand](docs/brand.md)

Zyronix verifies private benchmark results on Stellar. A Soroban contract verifies an Arkworks Groth16 proof over BN254 using Stellar's native curve operations. The contract issues a certificate for a Stellar address. Other contracts can check that certificate against a trust policy.

This first release candidate demonstrates a binary classifier with two unsigned 8-bit features and four private, labeled benchmark rows. The proof binds the number of correct predictions to registered commitments. Model parameters and benchmark rows stay with the prover. The evaluation score, subject, commitments and certification metadata are public.

## Stellar Testnet

The checked-in [deployment receipt](docs/deployments/testnet.json) records the contract, model, benchmark, profile, policy, certificate, WASM digest and transaction hashes. The test run submitted a valid proof, read back a score of 4 out of 4, and confirmed the policy passed. A simulation of the same proof with a score of 3 returned the contract's invalid-proof error.

- Contract `CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR`
- [Public verification explorer](https://zyronix-verification-explorer.ovallinen3.chatgpt.site/)
- [Certification transaction](https://stellar.expert/explorer/testnet/tx/74b449435aec836879e3f506ab524a548946fa27ceea97a24420cd6b80230c2f)
- [Deployment and CLI instructions](docs/testnet.md)
- [Storage maintenance and recovery](docs/storage-maintenance.md)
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
# Optional: public site with embedded explorer
# npm run site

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
| [services/indexer](services/indexer) | Optional SQLite event ingestion and continuity tracking |
| [apps/website](apps/website) | Branded public website; combined static build with explorer |
| [explorer](explorer) | Read-only Testnet certificate and policy explorer |

See [CONTRIBUTING.md](CONTRIBUTING.md) for onboarding and [SECURITY.md](SECURITY.md) for security reporting. Zyronix is distributed under the [Apache 2.0 license](LICENSE).
