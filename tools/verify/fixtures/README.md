# Development-only proof vector

Generated on December 7, 2026 using the reference Rust prover at commit 8b836ba862a185407b8c3a12d14eadb67a7e2da4 with the locked Arkworks dependencies and Rust 1.97.1. The model was fitted with tools/ml/prepare.py using the public synthetic training CSV; a separate four-row benchmark CSV was used for the witness. Both salts and the local setup were generated with OS randomness. The public context is scalar 1, not a Soroban-derived context. The proof is not an on-chain certificate.

Only the public verification key and evaluation are committed. The local setup is unreviewed and must never be admitted to a production profile. Fresh generation will produce different keys, commitments, and proofs. The independent py_ecc verifier confirms the supplied key's pairing equation, not ceremony integrity. See scripts/ml-proof-smoke.sh for the fresh proof pipeline.
