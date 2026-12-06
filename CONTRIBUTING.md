# Contributing to Zyronix

Start with the build and test commands in [README.md](README.md), then read the [architecture](docs/architecture.md) and [testnet walkthrough](docs/testnet.md). Existing work and reviewable proposals live in [GitHub Issues](https://github.com/Zyronix-protocol/Zyronix/issues).

1. Pick an issue, or open an issue describing the intended behavior and how to verify it.
2. Branch from `main`. Keep commits scoped to the behavior under review and include test coverage for cryptographic, authorization and wire-format changes.
3. Run the relevant local suites. For changes that affect proof encoding, trust policies or deployment, include an end-to-end receipt with the network, contract, transaction hash and ledger.
4. In the pull request, explain the effect on public inputs, trust assumptions, storage and SDK compatibility. Link the issue and record the commands you ran.

One way to review the protocol locally is to read `BenchmarkCircuit::generate_constraints` in the prover, then follow the corresponding public input order in `Zyronix::certify`. Contract tests use a seeded ceremony and never deploy those keys. Testnet work should use a fresh signing account and fresh circuit setup.

Keep private witness files, setup secrets and signing keys outside commits and issue comments. Report possible vulnerabilities through the process in [SECURITY.md](SECURITY.md).
