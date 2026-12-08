<p align="center"><img src="assets/brand/zyronix.webp" width="144" height="144" alt="Zyronix folded-Z logo"></p>

<h1 align="center">Zyronix Protocol</h1>
<p align="center"><strong>Private Intelligence. Public Proof.</strong></p>
<p align="center">Open-source, Stellar-native infrastructure for verifiable machine intelligence.</p>

[![CI](https://github.com/Zyronix-protocol/Zyronix/actions/workflows/ci.yml/badge.svg)](https://github.com/Zyronix-protocol/Zyronix/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-FCA311.svg)](LICENSE)

[Documentation](docs/README.md) · [Product](PRODUCT.md) · [Architecture](ARCHITECTURE.md) · [Roadmap](ROADMAP.md) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md)

> The BN254 verifier is for synthetic demonstrations on Testnet or a local network. See the [security advisory and scope](SECURITY.md#bn254-demonstrations).

## What is Zyronix?

Zyronix enables a developer to prove a precisely defined machine-learning evaluation without publicly revealing the model parameters or benchmark rows. A native Soroban verifier checks the Groth16 proof over BN254 and issues an address-bound certificate. Other Stellar smart contracts can enforce a policy against that certificate at the point of authorization.

This is infrastructure, not a token, wallet, payment application, AI chatbot, or general-purpose model host. The software includes a local ML toolkit, an actual proving engine, an independently implemented verifier, on-chain registries and certification, cross-contract policy interfaces, developer SDKs, operational tooling, a history API and a browser verification workspace.

**Maturity:** experimental reference implementation, tested locally and demonstrated on Stellar Testnet. No independent audit or production readiness claim. The reference circuit evaluates four rows of a two-feature unsigned integer binary classifier. Broader AI workloads require additional circuits and reviewed profiles.

## Why this problem matters

A model provider can claim 99% accuracy, but a consumer may have no access to the private model or evaluation set. Publishing either can expose intellectual property or confidential data. A database containing an asserted score does not demonstrate that the score was calculated correctly. Zyronix instead commits the artifacts, proves an exact evaluation relation, verifies the proof and records a policy-consumable certificate. Benchmark relevance, model provenance and the trusted setup still require governance; a mathematical proof cannot make unreliable source data truthful.

## System at a glance

```mermaid
flowchart LR
  A[Private ML artifacts] --> B[ML preparation]
  B --> C[Arkworks prover]
  C --> D[Independent verifier]
  C --> E[Stellar BN254 verifier]
  F[Authorized profile] --> E
  E --> G[Subject-bound certificate]
  G --> H[On-chain policy gate]
  G --> I[Event indexer and API]
  I --> J[Explorer and integrations]
```

The model and benchmark owners register salted commitments. The administrator and both owners approve a profile and verification key. The subject authorizes certification and supplies proof data bound to the network, verifier, profile, subject and nonce. The verifier checks the five public inputs, enforces the pairing equation, and records a certificate. A consuming contract calls the trusted verifier with its own expected subject, certificate and policy.

## Capabilities and maturity

| Component | Implementation | Scope |
| --- | --- | --- |
| ML preparation | Python | Restricted deterministic integer classifier, strict CSV, private witness export |
| Prover | Rust / Arkworks | Groth16 setup, commitments, proof, local verification, R1CS export |
| Independent verifier | Python / py_ecc | CAP-0074 point encoding, canonical scalars, G2 subgroup, pairing |
| Provenance | Python + prover | Local artifact integrity and signed reviewer provenance for development |
| Verifier and registries | Soroban | Native verification, model/benchmark/profile registration |
| Certification and policies | Soroban | Subject-bound certificate, revocation, versioned rules and administrator rotation |
| Developer SDKs | Rust, TypeScript, Python | Typed contract interfaces, reads and unsigned writes |
| CLI | TypeScript | Deploy, certify, manage registries and policies, and simulate storage maintenance |
| History indexer/API | Python + SQLite | Checkpointed Certified/Revoked ingestion; read-only API |
| Storage maintenance | Python and TypeScript | TTL inspection, unsigned planning and fee-capped renewal/restore |
| Website and explorer | HTML/CSS/TypeScript | Local static builds, reference Testnet inspection |
| Atlas16 threshold circuit | Rust / Python | Experimental 16-row private-score proof; not yet certified on-chain |
| Larger neural models, agent passports | Planned | Require new reviewed relations and integration evidence |

The independent verifier checks a supplied key and evaluation; it cannot decide whether the key is trustworthy. Local diagnostic metrics are not proof claims. The indexer is not a source of authorization.

## Quickstart: real private ML proof locally

Prerequisites: Rust via rustup (repository pin in [rust-toolchain.toml](rust-toolchain.toml)), Node.js 22.12+ (CI uses Node 24), Python 3.10+ and a POSIX shell. Stellar CLI is useful for Testnet and storage operations. No wallet, account or network access is required to generate a proof after dependencies are installed.

```sh
cargo build --locked -p zyronix-prover
python3 -m venv .venv-verify
.venv-verify/bin/python -m pip install -r tools/verify/requirements.txt
ZYRONIX_VERIFY_PYTHON="$PWD/.venv-verify/bin/python" \
  bash scripts/ml-proof-smoke.sh target/debug/zyronix-prover
```

The smoke test trains the synthetic reference model, creates a fresh private witness and local development setup, proves a 4/4 score, checks commitments and wire format, independently verifies the proof, compares R1CS exports and validates the setup manifest. Temporary private files are removed by the script. The scalar context in this demo is not an on-chain context.

To inspect the circuit without generating any witness or proof:

```sh
target/debug/zyronix-prover describe > /tmp/zyronix-constraints.json
python3 -c 'import json; d=json.load(open("/tmp/zyronix-constraints.json")); print(d["constraints"], d["instance_variables"], d["witness_variables"])'
```

The measured reference descriptor contains 1,636 constraints, six instance variables (including the constant-one slot) and 1,630 witness variables. Counts and matrix hashes are specific to the pinned implementation.

[Full local workflow, private artifacts and CLI usage](docs/usage.md).

Try the separate experimental [Atlas16 hidden-score relation](docs/atlas.md): `bash scripts/atlas-proof-smoke.sh target/debug/zyronix-prover`. It proves a public threshold over sixteen private benchmark rows without exporting the exact score. It is not compatible with v1 certificate semantics.

## Stellar Testnet

The existing reference deployment has recorded successful native proof verification, certificate issuance, changed-score rejection in simulation and a separate policy gate contract. Testnet can reset or archive data; always inspect current chain state.

- Contract: `CCI4WYGO5RZUI2XVN4UMUMEHVIUIXJBUGMZNX432SIDQQVUE7UHVBMXE`
- [Deployment receipt](docs/deployments/testnet.json)
- [Certification transaction](https://stellar.expert/explorer/testnet/tx/29a07e4391285db902c877d9351f3b775e1b3c4c61b8714e30ba111ef10f2c3b)
- [Cross-contract policy gate receipt](docs/deployments/policy-gate.json)
- [Recorded live indexer/storage observation](services/indexer/fixtures/testnet-observation.json)
- [Reproduce the Testnet workflow](docs/testnet.md)

Read a certificate without signing:

```sh
npm ci --ignore-scripts
npm run build
export ZYRONIX_SOURCE_ACCOUNT=GBZDITC2XBS3TYV5JSBPEH6BGU5FQLXGD6FB3XBSGCODSDMKAH3CN3RS
CONTRACT=CCI4WYGO5RZUI2XVN4UMUMEHVIUIXJBUGMZNX432SIDQQVUE7UHVBMXE
CERT=98531eee77bfe23463c02674ad9e62712086fd18b0a4e7b53f421ce9c09260af
POLICY=3318e52c6d937d7a3ad4e8126607fdb3574e69110038d8ae18178c0a58be1404
npm run cli -- certificate "$CONTRACT" "$CERT"
npm run cli -- check "$CONTRACT" "$POLICY" "$CERT" "$ZYRONIX_SOURCE_ACCOUNT"
```

A true verdict is limited to the selected verifier, policy, certificate and expected subject. The example address is used for simulation only. No signing secret is required.

## Run the verification workspace

```sh
npm ci --ignore-scripts
rustup target add wasm32-unknown-unknown
npm run site:build
npm run site
```

Open http://127.0.0.1:3001 to generate a proof locally, prepare Testnet certification for a registered evaluation, check a certificate, or browse its registry records. Policy verification uses the pinned reference contract and requires an independently expected subject. The hosted [verification workspace](https://zyronix-verification-explorer.ovallinen3.chatgpt.site/) and [classic explorer](https://zyronix-verification-explorer.ovallinen3.chatgpt.site/explorer/) also serve the demonstration. See the [workspace guide](apps/website/README.md) for file formats and signing requirements.

## Test the software

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo build --locked --release --target wasm32v1-none -p zyronix-contract
cargo build --locked -p zyronix-prover
bash scripts/ml-proof-smoke.sh target/debug/zyronix-prover

npm ci --ignore-scripts
npm test
node --test explorer/logic.test.mjs apps/website/site.test.mjs
rustup target add wasm32-unknown-unknown
npm run site:build
node --test apps/website/studio.test.mjs

python3 -m venv .venv
.venv/bin/python -m pip install ./sdk/python -r tools/verify/requirements.txt
.venv/bin/python -m unittest discover -s sdk/python/tests
.venv/bin/python -m unittest discover -s services/indexer -v
.venv/bin/python -m unittest discover -s scripts -p 'test_storage_maintenance.py' -v
.venv/bin/python -m unittest discover -s tools/ml -v
.venv/bin/python -m unittest discover -s tools/verify -v
.venv/bin/python -m unittest discover -s tools/provenance -v
```

Use the repository's pinned toolchain and lockfiles; the independent verifier's top-level dependency is pinned separately. CI builds actual WASM and executes Rust, TypeScript, Python and fresh proof tests. Some local storage tests require the optional Stellar CLI and are skipped if unavailable.

## Repository map

| Directory | Purpose |
| --- | --- |
| [contracts/zyronix](contracts/zyronix) | Native Soroban protocol and verifier |
| [crates/prover](crates/prover) | R1CS circuit, proof generation, setup and descriptor |
| [crates/sdk](crates/sdk) | Typed Soroban client and example policy gate |
| [tools/ml](tools/ml) | Private ML training/preparation and diagnostic metrics |
| [tools/verify](tools/verify) | Separate pairing verifier and public proof vector |
| [tools/provenance](tools/provenance) | Circuit and setup integrity manifest |
| [examples/ml](examples/ml) | Synthetic public training/model/benchmark examples |
| [sdk/typescript](sdk/typescript) | RPC reads and transaction builders |
| [sdk/python](sdk/python) | Python SDK and tests |
| [cli](cli) | Developer command line |
| [services/indexer](services/indexer) | Durable event history and read-only API |
| [scripts](scripts) | Reproducible demos, storage operations and smoke tests |
| [apps/website](apps/website) | Browser proof, certificate and registry workspace |
| [explorer](explorer) | Testnet verification interface |
| [docs](docs) | Specifications, guidance, receipts and handover |

## Privacy and trust

Private witnesses, model weights, benchmark rows and salts stay with the prover. The public score, subject, nonce, profile, commitments and ledger activity are visible. A prover who possesses both artifacts is not the same as a two-party private evaluation protocol. A local development setup has not established ceremony integrity. Profile governance determines which circuit, benchmark and key are accepted. Never infer live model execution, universal accuracy, fairness or real-world data authenticity from this reference proof.

Read [privacy boundaries](docs/privacy.md), [protocol reference](docs/protocol-reference.md) and [security policy](SECURITY.md) before integrating.

## Open-source contribution

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md), choose an actionable [issue](https://github.com/Zyronix-protocol/Zyronix/issues), and submit tested changes. The project welcomes cryptography, Stellar, ML, developer tooling, UI, security, testing and documentation contributors. Use [ROADMAP.md](ROADMAP.md) for acceptance criteria and [development status](docs/DEVELOPMENT_STATUS.md) for actual progress.

Distributed under the [Apache 2.0 licence](LICENSE). No native token or payment mechanism is required.

### Expanded developer workspace

The nine-view workspace adds a live reference dashboard, local wallet-account selection, cross-curve artifact inspection, local indexed history, and privacy controls. See [workspace guide](docs/workspace.md) for the optional same-origin server and precise limitations.

### Core V2: verified BLS Testnet workflow

A genuine Atlas16 threshold proof was certified on Stellar Testnet, then accepted by a separate pinned-policy consumer contract. Replay and wrong-subject attempts were rejected; revocation subsequently denied the consumer. See the [live exercise](docs/bls-testnet.md), [receipts](docs/deployments/bls-testnet.json), and [public proof](tools/verify/fixtures/bls-atlas16/vector.json). Development setup, synthetic data, historical revoked certificate. No production trust or Mainnet support.
