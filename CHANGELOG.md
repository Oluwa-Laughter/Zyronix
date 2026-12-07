# Changelog

## Unreleased — experimental development

- Added experimental Atlas16 threshold proof, 16-row witness preparation, independent verifier relation mode and cross-relation key rejection; no Atlas on-chain certificate deployment.

- Added strict CSV-based integer ML training and private witness preparation with local metrics.
- Added independent Python Groth16 verification using py_ecc, with real public proof vector and negative encoding/subgroup tests.
- Added real fresh ML-to-proof smoke test.
- Added setup-mode R1CS descriptor and public verification key export from proving key.
- Added local setup integrity manifests and tampering tests; no independently verified ceremony yet.
- Expanded developer documentation, protocol reference, privacy model, Stellar integration, contribution guidance and scaling agenda.

## Reference foundation — 0.1.0 workspace

- Arkworks Groth16 proof of four-row private binary classification.
- Native Stellar Soroban verification, registered model/benchmark profiles, subject-bound certificates and policies.
- Rust, Python and TypeScript SDKs, CLI and reference Testnet deployment receipts.
- SQLite event ingestion, read-only history API, checkpoint continuity and reset detection.
- Receipt-derived storage lifetime inspection and unsigned maintenance planning.
- Branded static website and verification explorer with explicit subject and reference contract scope.
- Recorded live Testnet certification event and storage observations.

This changelog describes repository development, not a published production release. See [development status](docs/DEVELOPMENT_STATUS.md) and GitHub commits for evidence.
