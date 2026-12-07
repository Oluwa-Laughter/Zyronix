# Threat model

## Proof security status

On 6 December 2026 the Ethereum Foundation advised treating BN254 as insecure against classical attackers. This affects trust in Zyronix's BN254 proofs regardless of Stellar's ability to calculate the pairing correctly. Use the BN254 path with synthetic data for interoperability testing. The current source rejects new BN254 profiles and certifications on Stellar Mainnet, and both policy checks deny authorization there. This guard limits supported deployment behavior. Moving production trust to a different reviewed proof implementation is a separate requirement. [Ethereum Foundation warning](https://blog.ethereum.org/2026/12/06/bn254-security-warning)

## Protected assets and actors

| Asset | Actors and trust | Relevant failure modes |
| --- | --- | --- |
| Private model, rows and salts | Prover and artifact owners control the witness and entropy | Host compromise, weak salts, accidental disclosure, and repeated observations of public scores |
| Benchmarks and evaluation profiles | Model and benchmark owners and the contract admin authorize profile admission | Corrupt provenance, contaminated labels, collusion, altered setup or verification key |
| Certificate validity | Ledger, intended subject, reviewed verifier and current policy | Replay, forgery, ambiguous subject, compromised registry authority and archived footprint |
| Client decisions | Integrator pins contract, network, policy or version and actual actor | Lookalike contract, wrong network, stale index data and false attribution to software currently running |

## Control design

The reference circuit range-constrains classifier inputs and intermediate comparison bits and binds all five public inputs into the proof. The verifier checks the canonical scalar range, point shape and proof equation. The host enforces G2 subgroup membership. Regression tests use tampered claims and independent public fixtures. In particular, verifying the pairing equation is subject to the underlying curve's security assumptions.

The proof context includes the network ID, verifier contract, profile, subject and nonce. Certificate keys bind the profile, subject and nonce. Soroban authorization enforces subject consent on issuance and administrator and owner consent on profile admission. Revocation, age and profile status are evaluated from live ledger state. Pinned rule versions separate policy edits from explicit certificate and profile invalidation.

The administrator can nominate a successor, revoke certificates and disable profiles. A successor's consent proves control of its authorization path at acceptance time. It offers limited recovery if the current administrator is already inaccessible. Multisignature custody, controlled succession and low privilege improve operating resilience.

The indexer checkpoints chain observations and reports discontinuities. It must not decide authorization. Archives and RPC failures may make a record unavailable. Integrators should fail closed when they cannot obtain an authoritative verdict.

## Security boundaries for future protocols

A committed dataset can still be biased, fabricated or shared with a model builder. Cryptographic verification checks computation given admitted inputs. It cannot establish representative sampling, challenge independence or agent execution identity by itself. Stronger claims need threat-specific benchmark custody, attestation or challenge design.

Before any production trust claim, review proof-system and curve security, canonical encodings, public-input constraints, setup provenance, resource budgets, storage restore, admin custody and the configuration an integrator pins. Publish review evidence and record remaining assumptions.
