# Zyronix roadmap

Status reflects observable repository evidence, not promises. See [development status](docs/DEVELOPMENT_STATUS.md).

| Milestone | Scope | Exit criteria |
|---|---|---|
| Genesis — reference | Four-row classifier, Groth16, Soroban registry/certificates/policies, SDKs and explorer | Baseline merged; CI passes; reproduce valid proof, tampered proof denial and downstream policy gate. |
| Genesis — hardening | Issues #1–#5: event continuity, storage lifecycle, interoperability, ceremony, governance | Restart/gap tests; restore and renewal demo; independent verifier vectors and budgets; verifiable transcript; versioned governance tests. |
| Atlas | Versioned benchmark profiles, larger evaluation relations, challenge windows and metrics | Exact specification; bounded arithmetic; negative tests; measured proof and ledger costs; preserve v1 compatibility or document migration. |
| Nexus | Developer workflow, durable indexer/API, website, evaluation studio and integrations | Reproducible quickstart; real RPC flows; clear error states; accessible UI; integration examples. |
| Veil | Hidden score thresholds and selected privacy-preserving metrics | Auditable relation and leakage analysis; soundness and interoperability tests. |
| Autonomous | Agent identity integration and capability passports | Explicit subject/model bindings; cross-contract policy checks; no unsupported runtime claims. |
| Horizon | Model expansion, proof aggregation research and production readiness | Independent security review, governance, ceremony and operational readiness. |

Prioritize issues [#1](https://github.com/Zyronix-protocol/Zyronix/issues/1), [#2](https://github.com/Zyronix-protocol/Zyronix/issues/2), [#3](https://github.com/Zyronix-protocol/Zyronix/issues/3), [#4](https://github.com/Zyronix-protocol/Zyronix/issues/4), and [#5](https://github.com/Zyronix-protocol/Zyronix/issues/5). Keep each contribution independently testable. No Mainnet deployment is planned until readiness gates are met.


## Evidence-based milestone breakdown

- Genesis reference: implemented and demonstrated on Testnet. Preserve the five-input relation and current wire encodings.
- Genesis hardening: event indexer and API implemented with live Certified observation; storage TTL inspection implemented, actual archival recovery still pending; independent py_ecc verification and G2 negative tests implemented, independent proof generation and WASM resource regressions pending; local constraint/key manifests implemented, independently verified ceremony pending; administrator rotation and immutable policy versions pending.
- Atlas: restricted private ML preparation and real proof smoke implemented. Larger circuits and metric relations require explicit new version semantics, collision-safe dataset commitments and measured budgets.
- Nexus: SDKs, CLI, branded website/explorer and local history API implemented. Public deployment, production indexing operations, broader SDK ergonomics and evaluation studio pending.
- Veil/Autonomous/Horizon: research and implementation targets, not deployed capabilities. See [scaling and research](docs/scaling.md).

For each release, record exact test results and observed deployment state in [development status](docs/DEVELOPMENT_STATUS.md).

Atlas progress: [Atlas16](docs/atlas.md) now proves a private correct count meeting a public bound over sixteen rows. The Rust and independent Python proof checks passed; versioned on-chain certification and measured ledger costs remain outstanding.

## Production proof curve

The 6 December 2026 BN254 advisory makes a reviewed alternative curve and new proof artifacts prerequisites for production trust. Evaluate Stellar CAP-0059 BLS12-381 with a separately versioned ABI, independent fixtures, resource measurements and reviewed setup procedures. See [ADR 0001](docs/adr/0001-bn254-demo-scope.md).
