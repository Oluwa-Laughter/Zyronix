# Protocol reference

This document describes the implemented contract interface. It is not a commitment to unreviewed future versions. Canonical Rust wire types live in [crates/sdk/src/lib.rs](../crates/sdk/src/lib.rs); implementation lives in [contracts/zyronix/src/lib.rs](../contracts/zyronix/src/lib.rs).

## Types

| Type | Fields |
| --- | --- |
| Artifact | owner: Address; commitment: U256 |
| VerifyingKey | alpha: BytesN<64>; beta/gamma/delta: BytesN<128>; ic: Vec<BytesN<64>> (six entries) |
| Proof | a/c: BytesN<64>; b: BytesN<128> |
| Profile | model, benchmark, circuit: BytesN<32>; key: VerifyingKey |
| Policy | profile: BytesN<32>; min_score: u32; max_age_ledgers: u32; active: bool |
| AdminNomination | id: u32, successor: Address, expires_at: u32 |
| Certificate | profile: BytesN<32>; subject: Address; score: u32; evidence: U256; nonce: BytesN<32>; issued_at: u32; revoked: bool |

An identifier or nonce is 32 bytes, not a field scalar. A U256 supplied as a BN254 Fr must be canonical. The score is an integer 0–4. G1 points are x||y; G2 points are x.c1||x.c0||y.c1||y.c0, each coordinate limb 32-byte big-endian. See [whitepaper](whitepaper.md).

## Contract methods

| Method | Arguments after Env | Return | Authorization / semantics |
| --- | --- | --- | --- |
| __constructor | admin | void | admin authorizes |
| admin | none | Address | Current administrator |
| pending_admin | none | Option<AdminNomination> | Pending successor and expiry |
| nominate_admin | successor, expires_at | Result<u32, Error> | Current administrator authorizes |
| accept_admin | id | Result<(), Error> | Named successor authorizes before expiry |
| cancel_admin | id | Result<(), Error> | Current administrator authorizes the exact nomination |
| register_model | artifact | model ID | owner; unique canonical commitment |
| register_benchmark | artifact | benchmark ID | owner; unique canonical commitment |
| model | id | Option<Artifact> | read |
| benchmark | id | Option<Artifact> | read |
| register_profile | id, profile | Result<(), Error> | admin and both artifact owners; unique ID, valid key |
| profile | id | Option<Profile> | read |
| profile_active | id | bool | false if missing or disabled |
| disable_profile | id | Result<(), Error> | admin; permanent disabling |
| set_policy | id, policy | Result<(), Error> | admin; current rules mutable, profile exists, score <=4, positive age |
| policy | id | Option<Policy> | read current rules |
| policy_head | id | Option<u32> | Read current version number, when versioned |
| policy_version | id, version | Option<Policy> | Read immutable rule values |
| context | profile, subject, nonce | U256 | read deterministic network-bound scalar |
| certify | profile_id, subject, score, evidence, nonce, proof | certificate ID | subject; valid profile, unique ID and valid proof |
| certificate | id | Option<Certificate> | read |
| revoke | id | Result<(), Error> | admin; irreversible revocation in current record, idempotent |
| satisfies | policy_id, id, subject | bool | read current authorization predicate |
| satisfies_version | policy_id, version, id, subject | bool | Apply pinned rule values to current certificate and profile state |

Methods returning a Result can fail with contract errors; malformed points or archival may also trap at host level. Clients must treat all failures as denial or unavailable, not success.

## Identity and context

Artifact ID: SHA-256 of Soroban XDR tuple (domain kind, owner, commitment). Certificate ID: SHA-256 of XDR tuple (profile, subject, nonce). Profile and policy IDs are supplied by the administrator. A certificate ID is not a bearer credential; the intended subject must be independently determined by the consuming application.

Context: SHA-256 of XDR tuple (ZYRONIX1, network ID, contract address, profile ID, subject, nonce), first digest byte set to zero. This yields a 248-bit canonical Fr scalar. The circuit binds context through its evidence commitment.

Public inputs in order:

1. Model commitment.
2. Benchmark commitment.
3. Context.
4. Score.
5. Evidence.

The circuit uses the exact Poseidon parameterization and relation described in [whitepaper](whitepaper.md). The verification key has six IC points including the constant coefficient. The contract cannot infer which circuit generated a key; profile admission is a trust boundary.

## Policy predicate

A policy passes only if the policy exists and is active, the certificate exists and is not revoked, the subject matches exactly, the certificate profile equals the policy profile, the profile is active, score is at least min_score and checked ledger age is within max_age_ledgers. Future-issued records and arithmetic underflow cannot satisfy the age predicate. Invocation failure is not a positive verdict.

The governance-enabled verifier exposes both a mutable head and immutable rule versions. Pin the verifier address, network, policy ID and version to follow a specific rule. Legacy policies remain mutable until their first authorized write through the governance-enabled verifier. See the [governance runbook](governance.md).

## Contract errors

| Code | Name | Meaning |
| --- | --- | --- |
| 1 | Missing | Referenced entity absent |
| 2 | Duplicate | ID already registered |
| 3 | InvalidField | Scalar outside canonical field |
| 4 | InvalidScore | Score outside reference range |
| 5 | InvalidKey | Invalid key shape or identity/failed host validation |
| 6 | InvalidProof | Identity proof point or failed pairing equation |
| 7 | InvalidPolicy | Score or max age outside allowed domain |
| 8 | DisabledProfile | Profile is not active |
| 9 | InvalidNomination | Expired nomination or invalid nominee or expiry |
| 10 | StaleNomination | Nomination ID is missing, canceled, replaced or consumed |
| 11 | GovernanceOverflow | Counter cannot represent a new nomination or policy version |
| 12 | UnsupportedNetwork | The BN254 demo cannot admit a profile or certify on Stellar Mainnet |

Host-level errors may occur instead for malformed points, authorization or missing archived state. Clients should surface them explicitly.

## Events and history

Certified topics: symbol certified, 32-byte certificate ID, subject address; data: profile ID and score. Revoked topics: symbol revoked, certificate ID. The indexer preserves raw XDR, transaction hash, event ID and ledger and uses ledger-hash checkpoints. Current validity still requires on-chain reads.

Local history API:

- GET /v1/status — coverage and continuity status; authoritative false.
- GET /v1/events — optional certificate, kind, after and limit parameters; paginated event list with next_cursor.
- Errors: 400 invalid query, 404 unknown endpoint, 503 unavailable index.

See [indexer guide](../services/indexer/README.md). No write or signing endpoint is exposed.

Both policy evaluation methods return false on Stellar Mainnet for this BN254 verifier. See the [curve decision](adr/0001-bn254-demo-scope.md).
