# Development status — 2026-12-07

## Handover baseline

PR [#6](https://github.com/Zyronix-protocol/Zyronix/pull/6) merged into main at d20ba0c0fc7c4c5b13f4d24e2ba12a45bbc56312. [CI run 47843229577](https://github.com/Zyronix-protocol/Zyronix/actions/runs/47843229577) completed successfully for Rust, TypeScript and Python. These are existing GitHub results, not tests rerun in the handover session.

Implemented in the baseline: four-row private binary classifier; Arkworks Groth16 prover; native Soroban BN254 verifier; model/benchmark/profile registries; subject-bound certificates and policy checks; Rust/TypeScript/Python clients; CLI; read-only explorer.

[Verifier receipt](deployments/testnet.json) and [downstream gate receipt](deployments/policy-gate.json) report a successful proof, altered score rejection in simulation and wrong-subject denial. Current chain availability has not been independently checked in this handover. Testnet can reset.

## Current limitations

Reference circuit only; developer-generated setup; no independent audit; limited governance, storage lifecycle and history indexing. Public score and metadata remain visible. The explorer is not an authority for arbitrary contracts.

## Next priorities

Implement event ingestion with explicit continuity gaps (#1); storage maintenance (#2); independent proof and resource regressions (#3); ceremony transcript (#4); recoverable administration and immutable policy versioning (#5). Expand evaluation support only with exact relations and measured resource bounds.

The project owner requires all Git operations through the connected GitHub app rather than the remote machine account.

## Event indexing

Implemented a dependency-free SQLite event consumer under services/indexer, with durable checkpoints, ledger hash continuity, event deduplication, bounded pagination, sticky gaps and read-only history export. 13 fixture tests passed on LAUGHTER; live RPC previously returned HTTP 403, so live ingestion is not yet validated. CI includes the fixture suite. Issue #1 remains open until live verification and review.

## Read-only history API

Implemented loopback-only HTTP status and paginated/filterable event history endpoints over read-only SQLite snapshots. Five HTTP and database tests plus the 13 ingestion tests passed on LAUGHTER. No public deployment or live RPC ingestion is claimed.

## Public protocol website

Added a responsive static protocol website using the official palette, real documentation links, honest reference implementation scope, deployment evidence and developer quickstart. Four source tests passed and the dependency-free site built on LAUGHTER. The combined site/explorer build is wired into CI; browser visual review and public deployment remain outstanding. The approved logo asset is not yet in the repository.

## Storage lifecycle tooling

Added receipt-driven, read-only TTL inspection and unsigned restore/extend planning for WASM, instance and five persistent keys. Nine tests passed on LAUGHTER, including independent Stellar CLI XDR round-trips for all seven ledger keys. The live P25+ restoration exercise and actual resource estimates are outstanding; issue #2 remains open.

## Explorer trust boundaries and approved brand asset

The explorer requires an independently supplied expected subject for policy verdicts, distinguishes arbitrary contract responses from the reference address, exposes evidence and nonce, and hides stale results on errors. Four new verdict tests passed on LAUGHTER; the existing three SDK tests and four website checks passed again. TypeScript compilation and the combined website/explorer build succeeded. The approved 320px folded-Z derivative was verified by SHA-256 and is copied into both static outputs. This is not a production trust oracle or a newly deployed website.
