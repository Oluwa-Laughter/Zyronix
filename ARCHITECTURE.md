# Architecture entry point

The canonical implementation description is [docs/architecture.md](docs/architecture.md); the exact reference relation and wire format are in [docs/whitepaper.md](docs/whitepaper.md).

- Off-chain: Rust/Arkworks prover commits private model and benchmark witnesses and generates Groth16 proofs.
- On-chain: Soroban reconstructs the public statement, verifies BN254 pairings, stores subject-bound certificates and evaluates policies.
- Integration: Rust contract client, TypeScript and Python SDKs, CLI and read-only explorer.
- Future infrastructure: event indexer, storage lifecycle tooling, versioned policies, additional circuits and agent capability discovery.

Chain state, approved circuit provenance, verification keys and trusted setup are explicit trust boundaries. The indexer is not a substitute for on-chain authorization.
