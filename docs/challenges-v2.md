# Challenge protocol v2 (experimental)

A benchmark curator commits to a salted benchmark commitment before participants commit models. After the commit window closes, the curator reveals that commitment, not necessarily the raw benchmark rows. A participant must own the registered model commitment and use an AtlasThreshold admitted profile with the same curator, model and benchmark. A successful round submission atomically issues a normal subject-bound certificate and stores its association with the round. A certificate obtained outside this workflow is not a challenge submission. The normal certificate can remain valid after a round finalizes; policy validity still depends on the live registry.

```mermaid
stateDiagram-v2
    [*] --> Committing
    Committing --> Cancelled: curator before reveal deadline
    Committing --> Revealed: valid opening after commit deadline
    Committing --> Failed: reveal deadline missed
    Revealed --> Finalized: submission deadline reached
```

All windows are half-open ledger intervals: model commitment before commit_end; reveal from commit_end inclusive to reveal_end exclusive; submission after reveal and before submit_end. Anyone may finalize after the corresponding deadline. Cancellation is restricted to the curator and only before reveal. Every mutation is exact-Testnet-only. Host or storage errors deny rather than authorize. Each round allows one immutable model commitment and one successful submission per subject.

Seal: SHA-256 of Soroban XDR tuple (ZSEALV2, network ID, verifier contract, curator, round_salt, commit_end, reveal_end, submit_end, benchmark_commitment, opening). Use independent random nonzero 32-byte round salt and opening; do not publish the opening before reveal. The round ID hashes (ZROUNDV2, config). The submission nonce hashes (ZCHALV2, network ID, verifier contract, round ID, subject). Fetch challenge_nonce and then context(profile, subject, nonce) before proving; a proof from a different round cannot satisfy the recomputed context. Ordinary issuance of the same nonce before submission can prevent that subject from using it again; do not submit a challenge proof through the ordinary certification endpoint.

The curator may know the dataset earlier, collude, withhold reveal or choose biased labels. This protocol only enforces commitment order and the admitted relation. The prover still needs access to the private rows. Public ledger data includes participants, salted commitments, round timings and the proven threshold. Repeated threshold claims can leak information. No production privacy, fairness or setup guarantees. Use synthetic data only. Persistent entries are extended through the submission deadline, subject to network limits. Archived records require restoration; lack of a record never grants authorization. Long-term renewal and archival drills are still outstanding. No live Testnet deployment claim.

Tests exercise real Atlas proof issuance, wrong opening, wrong profile, missing authorization, duplicate submission, cross-round replay, cancellation, late registration, missed reveal, finalization and wrong network. Run in experiments/bls12-381: cargo test --locked --test challenge.
