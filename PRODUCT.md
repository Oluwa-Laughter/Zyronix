# Product: Zyronix Protocol

**Private intelligence. Public proof.** Zyronix provides proof-backed AI capability claims that other Stellar contracts can evaluate without exposing model weights or benchmark rows publicly.

## Users and jobs

| User | Job |
|---|---|
| Model developer | Commit a model and generate a reproducible evaluation proof. |
| Benchmark owner | Register a dataset commitment and approve an explicit evaluation relation. |
| Protocol operator | Admit reviewed verification keys, manage policies and revoke invalid certificates. |
| Stellar integrator | Check the exact subject, profile, score, age and revocation on-chain. |
| Researcher | Reproduce the proof pipeline and compare cost, constraints and assumptions. |

## Current product

The reference implementation proves the score of a four-row binary classifier in Arkworks Groth16 and verifies it natively on Soroban. Model and benchmark owners and the administrator authorize profiles. The subject authorizes issuance. Rust, TypeScript and Python clients, CLI and read-only explorer are available in source. The deployment receipts describe Testnet demonstrations, not production guarantees.

## Requirements

1. Exact, versioned proof statements with private witnesses and explicit public inputs.
2. Native Stellar verification, subject-bound certification and composable on-chain policy checks.
3. Reproducible test fixtures, resource measurements and verifiable deployment records.
4. Secure lifecycle: storage renewal, archival restoration, revocation and recoverable governance.
5. A developer workflow from evaluation to proof to certificate to downstream policy gate.
6. Clearly labeled indexed history, live authoritative reads and unverified claims.
7. Accessible, restrained interfaces using the official brand palette.

## Non-goals

No wallet product, swaps, native token, escrow or payment application. No claim that a benchmark establishes general intelligence, truthful inputs, live model execution or universal fairness. The initial prover has access to both private artifacts; separate-party evaluation requires additional mechanisms.

## Success measures

Track reproducible valid and invalid proof tests, verification resource budgets, documented third-party integrations, successful fresh-environment quickstarts, indexing continuity, and externally reviewed security assumptions. Do not invent adoption metrics.

Release criteria: tests pass, supported claims and public inputs are specified, known limits are documented, and deployment evidence is reproducible. Production requires a reviewed setup, verifier, governance and operational plan.
