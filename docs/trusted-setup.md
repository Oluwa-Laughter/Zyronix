# Groth16 setup provenance

Zyronix's BN254 implementation is for development and public Testnet demonstrations with synthetic data. The Ethereum Foundation's December 2026 security advisory finds that BN254 should be treated as insecure against classical attackers. Verified provenance cannot restore the soundness of BN254 proofs. [Ethereum Foundation security advisory](https://blog.ethereum.org/2026/12/06/bn254-security-warning)

The reference prover uses Arkworks' circuit-specific Groth16 setup with the Libsnark R1CS-to-QAP reduction. The `ceremony` commands bind one setup artifact pair to the source and finalized R1CS, then collect signatures from reviewers designated by the operator. These signatures establish artifact provenance subject to the reviewers' trust policy. They provide no mathematical verification of phase-2 MPC contributions, no evidence of toxic-waste destruction, and no independent guarantee that a signer inspected the claimed artifacts. [Arkworks generator](https://docs.rs/ark-groth16/0.5.0/src/ark_groth16/generator.rs.html)

## Record and verify a development setup

Build the Rust CLI from the intended revision. The binary records source and pin digests at build time. Rebuild from the original checkout to verify an older manifest.

```sh
cargo build --locked -p zyronix-prover
PROVER=target/debug/zyronix-prover
umask 077
mkdir -p artifacts/ceremony
RUN=artifacts/ceremony

"$PROVER" setup "$RUN/proving-key.bin" > "$RUN/verification-key.json"
"$PROVER" ceremony fingerprint
"$PROVER" ceremony manifest "$RUN/proving-key.bin" "$RUN/verification-key.json" > "$RUN/manifest.json"
```

For a local fixture, the following commands generate two reviewer identities. In a shared development review, reviewers generate and keep their own signing keys, and the operator confirms the public keys independently before configuring the trusted list.

```sh
"$PROVER" ceremony new-signer "$RUN/reviewer-a.secret" > "$RUN/reviewer-a.pub"
"$PROVER" ceremony new-signer "$RUN/reviewer-b.secret" > "$RUN/reviewer-b.pub"

python3 - "$RUN" <<'PY' > "$RUN/trust.json"
import json
import sys
from pathlib import Path
run = Path(sys.argv[1])
print(json.dumps({
    "version": 1,
    "threshold": 2,
    "reviewer_public_keys": [
        (run / f"reviewer-{name}.pub").read_text().strip() for name in ("a", "b")
    ],
}, indent=2))
PY

"$PROVER" ceremony attest "$RUN/manifest.json" "$RUN/proving-key.bin" \
  "$RUN/verification-key.json" "$RUN/reviewer-a.secret" > "$RUN/transcript-a.json"
"$PROVER" ceremony attest "$RUN/manifest.json" "$RUN/proving-key.bin" \
  "$RUN/verification-key.json" "$RUN/reviewer-b.secret" "$RUN/transcript-a.json" \
  > "$RUN/transcript.json"
"$PROVER" ceremony verify "$RUN/manifest.json" "$RUN/transcript.json" "$RUN/trust.json" \
  "$RUN/proving-key.bin" "$RUN/verification-key.json"
```

Each reviewer signs after the CLI recomputes the current source, dependency and R1CS pins, validates the BN254 points, and checks that the exact Stellar-format verification key matches the one embedded in the proving key. Supply a trust policy obtained independently of the transcript. A compromised reviewer quorum can attest arbitrary claims. Preserve the expected manifest and transcript-head hashes through a trusted channel if the exact history matters. A shorter transcript can still pass if it retains a sufficient quorum.

Use a dedicated directory for all ceremony and proof artifacts. Keep reviewer signing keys, witness files and any secret setup material outside Git and public artifact bundles. The fixture uses deterministic keys only inside the test suite.

## Version 1 formats

| Field | Encoding |
| --- | --- |
| Manifest version and classification | Integer `1` and string `development-provenance` |
| Build identity | Circuit name and SHA-256 of the exact bytes of `crates/prover/src/lib.rs`, both Cargo manifests, `Cargo.lock` and `rust-toolchain.toml` |
| Proving key | SHA-256 of Arkworks compressed canonical BN254 proving-key bytes |
| Verification key | SHA-256 of the exact CAP-0074 JSON export bytes, including whitespace |
| Manifest ID | SHA-256 of the exact manifest file bytes |
| Transcript policy | Version `1`, a positive threshold and an independently supplied list of unique 32-byte Ed25519 public keys in lowercase hex |

The R1CS hash starts with the bytes of `zyronix/r1cs/bn254/libsnark/v1` followed by a zero byte. It absorbs instance count, witness count and constraint count as unsigned 64-bit big-endian integers. Instance count includes the implicit constant-one variable. For matrices A, B and C, it then absorbs the rows in Arkworks setup order. Each row begins with a big-endian 64-bit count and contains ordered pairs of big-endian 64-bit column indices and canonical 32-byte BN254 Fr coefficients. Terms for the same column are summed in Fr and zero sums are omitted. The fingerprint captures the finalized relation and optimization ordering used by Arkworks. For this version it covers 6 instances, 1,630 witnesses and 1,636 constraints.

An attestation signs `domain || manifest_id || entry_index || previous_entry_id || reviewer_public_key`. The domain is `zyronix/groth16/provenance/attestation/v1` followed by a zero byte. The entry index is a zero-based big-endian 64-bit integer and the initial previous ID is 32 zero bytes. An entry ID is the SHA-256 of `zyronix/groth16/provenance/entry/v1`, a zero byte, the signed message and the raw 64-byte signature. The verifier rejects invalid, duplicate or untrusted signatures and a broken chain.

## Use the verified key

Before a development profile registration, confirm the record uses the verification key JSON values from the verified pair. The current Soroban profile stores a 32-byte circuit identifier and the verification key. The demonstration script uses the source digest as the circuit identifier. Keep the distinct semantic R1CS fingerprint and manifest ID with the off-chain registration record. The contract checks the admitted key and point encodings. Reviewers establish the intended relation and provenance off-chain.

The CLI can also verify an exported evaluation offline.

```sh
"$PROVER" verify "$RUN/verification-key.json" "$RUN/evaluation.json"
```

This checks the proof against the five public inputs in protocol order, with canonical scalar and point validation. To establish which registry records or contract produced a statement, also compare those inputs to the intended network context, subject and approved profile.

Cryptographic MPC verification tools must agree on the circuit, group, QAP reduction and key format. The current tool verifies a signed provenance transcript for native Arkworks keys. In particular, snarkjs verifies Circom `.zkey` contributions against an R1CS and Powers of Tau file, and Arkworks' Circom compatibility path uses a different reduction. Importing a Circom artifact into this native setup is outside this format. [snarkjs phase-2 verification](https://github.com/iden3/snarkjs#19-verify-the-latest-zkey) · [Arkworks Circom reduction guidance](https://github.com/arkworks-rs/circom-compat#r1cs-to-qap-mapping)
