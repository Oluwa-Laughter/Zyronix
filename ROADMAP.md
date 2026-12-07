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
