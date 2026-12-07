# ADR 0001 — Keep BN254 on the demonstration path

**Status** Accepted for this release.

Zyronix's reference path depends on Groth16 over BN254 and CAP-0074. The 6 December 2026 Ethereum Foundation alert changes its security assumptions. We retain it for public synthetic vectors, recorded Testnet evidence, local integrations and resource measurements. The current contract rejects new BN254 profiles and certifications on the canonical Stellar Public Network and returns false from both policy checks there.

A ledger transaction can establish that the runtime accepted a proof. Curve security, setup quality and circuit review determine the security of the claimed relation. Testnet acceptance and signed provenance cannot restore a broken curve assumption.

The next verifier should explicitly identify the curve and relation version, use a separate verifier identity or an independently reviewed migration, and require new proofs and new verification keys. Stellar's native BLS12-381 support is a candidate. A migration must separately evaluate point canonicalization, subgroup checks, scalar arithmetic, ceremony tooling, WASM resource headroom and client compatibility. [Ethereum Foundation warning](https://blog.ethereum.org/2026/12/06/bn254-security-warning) · [Stellar CAP-0059](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0059.md)
