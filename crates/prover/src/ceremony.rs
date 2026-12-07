use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey as ReviewerKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

use zyronix_prover::{
    constraint_fingerprint, validate_verifying_key, verifying_key, ConstraintFingerprint,
    VerifyingKey,
};

use crate::artifacts::{
    decode_proving_key, read_bounded, CliResult, DOCUMENT_LIMIT, PROVING_KEY_LIMIT,
};

const VERSION: u16 = 1;
const CLASSIFICATION: &str = "development-provenance";
const CIRCUIT: &str = "zyronix/binary-classifier/1";
const MAX_REVIEWERS: usize = 256;
const ATT_SIGNATURE_DOMAIN: &[u8] = b"zyronix/groth16/provenance/attestation/v1\0";
const ATT_CHAIN_DOMAIN: &[u8] = b"zyronix/groth16/provenance/entry/v1\0";

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildFingerprint {
    circuit: String,
    circuit_source_sha256: String,
    r1cs: ConstraintFingerprint,
    workspace_manifest_sha256: String,
    prover_manifest_sha256: String,
    cargo_lock_sha256: String,
    rust_toolchain_sha256: String,
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u16,
    classification: String,
    build: BuildFingerprint,
    proving_key_sha256: String,
    verifying_key_sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transcript {
    version: u16,
    manifest_sha256: String,
    attestations: Vec<Attestation>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    reviewer_public_key: String,
    previous_entry_sha256: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    version: u16,
    threshold: usize,
    reviewer_public_keys: Vec<String>,
}

#[derive(Serialize)]
struct Verification {
    valid: bool,
    classification: &'static str,
    verified_reviewers: usize,
    manifest_sha256: String,
    transcript_head_sha256: String,
    r1cs_sha256: String,
    circuit_source_sha256: String,
}

pub(crate) fn run(args: &[&str]) -> CliResult<()> {
    match args {
        [] | ["--help"] | ["help"] => println!(
            "zyronix-prover ceremony <fingerprint | manifest PK VK | new-signer SIGNER_SECRET | attest MANIFEST PK VK SIGNER_SECRET [PRIOR_TRANSCRIPT] | verify MANIFEST TRANSCRIPT TRUST PK VK>"
        ),
        ["fingerprint"] => print_json(&build_fingerprint()?)?,
        ["manifest", pk, vk] => {
            let (pk, vk) = read_key_artifacts(pk, vk)?;
            print_json(&build_manifest(&pk, &vk)?)?;
        }
        ["new-signer", path] => {
            let key = SigningKey::generate(&mut OsRng);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(key.as_bytes())?;
            file.sync_all()?;
            println!("{}", hex::encode(key.verifying_key().to_bytes()));
        }
        ["attest", manifest, pk, vk, signer, prior @ ..] if prior.len() <= 1 => {
            let manifest = read_bounded(manifest, DOCUMENT_LIMIT)?;
            let parsed: Manifest = serde_json::from_slice(&manifest)?;
            let (pk, vk) = read_key_artifacts(pk, vk)?;
            verify_manifest(&parsed, &pk, &vk)?;
            let digest = sha256(&manifest);
            let transcript = match prior {
                [path] => serde_json::from_slice(&read_bounded(path, DOCUMENT_LIMIT)?)?,
                _ => Transcript {
                    version: VERSION,
                    manifest_sha256: hex::encode(digest),
                    attestations: Vec::new(),
                },
            };
            let seed = read_bounded(signer, 32)?;
            let key = SigningKey::from_bytes(
                seed.as_slice().try_into().map_err(|_| "invalid signing key size")?,
            );
            print_json(&append_review(transcript, digest, &key)?)?;
        }
        ["verify", manifest, transcript, trust, pk, vk] => {
            let manifest = read_bounded(manifest, DOCUMENT_LIMIT)?;
            let transcript = read_bounded(transcript, DOCUMENT_LIMIT)?;
            let trust = read_bounded(trust, DOCUMENT_LIMIT)?;
            let (pk, vk) = read_key_artifacts(pk, vk)?;
            print_json(&verify_bundle(&manifest, &transcript, &trust, &pk, &vk)?)?;
        }
        _ => return Err("invalid ceremony arguments. Run zyronix-prover ceremony --help".into()),
    }
    Ok(())
}

fn print_json(value: &impl Serialize) -> CliResult<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn read_key_artifacts(pk: &str, vk: &str) -> CliResult<(Vec<u8>, Vec<u8>)> {
    Ok((
        read_bounded(pk, PROVING_KEY_LIMIT)?,
        read_bounded(vk, DOCUMENT_LIMIT)?,
    ))
}

fn build_fingerprint() -> CliResult<BuildFingerprint> {
    Ok(BuildFingerprint {
        circuit: CIRCUIT.to_string(),
        circuit_source_sha256: sha256_hex(include_bytes!("lib.rs")),
        r1cs: constraint_fingerprint()?,
        workspace_manifest_sha256: sha256_hex(include_bytes!("../../../Cargo.toml")),
        prover_manifest_sha256: sha256_hex(include_bytes!("../Cargo.toml")),
        cargo_lock_sha256: sha256_hex(include_bytes!("../../../Cargo.lock")),
        rust_toolchain_sha256: sha256_hex(include_bytes!("../../../rust-toolchain.toml")),
    })
}

fn build_manifest(pk: &[u8], vk: &[u8]) -> CliResult<Manifest> {
    let build = build_fingerprint()?;
    verify_artifact_pair(pk, vk, &build.r1cs)?;
    Ok(Manifest {
        version: VERSION,
        classification: CLASSIFICATION.to_string(),
        build,
        proving_key_sha256: sha256_hex(pk),
        verifying_key_sha256: sha256_hex(vk),
    })
}

fn verify_manifest(manifest: &Manifest, pk: &[u8], vk: &[u8]) -> CliResult<()> {
    if manifest.version != VERSION || manifest.classification != CLASSIFICATION {
        return Err("unsupported ceremony manifest version or setup classification".into());
    }
    if manifest.build != build_fingerprint()? {
        return Err("manifest does not match this circuit or pinned build inputs".into());
    }
    if manifest.proving_key_sha256 != sha256_hex(pk) {
        return Err("proving key SHA-256 does not match manifest".into());
    }
    if manifest.verifying_key_sha256 != sha256_hex(vk) {
        return Err("verification key SHA-256 does not match manifest".into());
    }
    verify_artifact_pair(pk, vk, &manifest.build.r1cs)
}

fn verify_artifact_pair(pk: &[u8], vk: &[u8], shape: &ConstraintFingerprint) -> CliResult<()> {
    let key = decode_proving_key(pk, shape)?;
    let wire: VerifyingKey = serde_json::from_slice(vk)?;
    if verifying_key(&key) != wire {
        return Err(
            "verification key differs from the proving key's embedded verification key".into(),
        );
    }
    validate_verifying_key(&wire)?;
    Ok(())
}

fn verify_bundle(
    raw_manifest: &[u8],
    raw_transcript: &[u8],
    raw_trust: &[u8],
    pk: &[u8],
    vk: &[u8],
) -> CliResult<Verification> {
    let manifest = serde_json::from_slice::<Manifest>(raw_manifest)?;
    let transcript = serde_json::from_slice::<Transcript>(raw_transcript)?;
    let trust = serde_json::from_slice::<Trust>(raw_trust)?;
    let digest = sha256(raw_manifest);
    let (reviewers, head) = verify_chain(&transcript, digest)?;
    let policy = trusted_reviewers(&trust)?;
    if !reviewers.is_subset(&policy) {
        return Err("transcript contains an untrusted reviewer".into());
    }
    if reviewers.len() < trust.threshold {
        return Err("reviewer quorum has not been reached".into());
    }

    verify_manifest(&manifest, pk, vk)?;
    Ok(Verification {
        valid: true,
        classification: CLASSIFICATION,
        verified_reviewers: reviewers.len(),
        manifest_sha256: hex::encode(digest),
        transcript_head_sha256: hex::encode(head),
        r1cs_sha256: manifest.build.r1cs.sha256,
        circuit_source_sha256: manifest.build.circuit_source_sha256,
    })
}

fn trusted_reviewers(trust: &Trust) -> CliResult<BTreeSet<[u8; 32]>> {
    if trust.version != VERSION
        || trust.threshold == 0
        || trust.threshold > trust.reviewer_public_keys.len()
        || trust.reviewer_public_keys.len() > MAX_REVIEWERS
    {
        return Err("invalid ceremony trust policy".into());
    }
    let mut keys = BTreeSet::new();
    for key in &trust.reviewer_public_keys {
        let key = decode_hex(key)?;
        if ReviewerKey::from_bytes(&key)?.is_weak() || !keys.insert(key) {
            return Err("weak or duplicate reviewer key in trust policy".into());
        }
    }
    Ok(keys)
}

fn append_review(
    mut transcript: Transcript,
    digest: [u8; 32],
    key: &SigningKey,
) -> CliResult<Transcript> {
    let (reviewers, previous) = verify_chain(&transcript, digest)?;
    let signer = key.verifying_key().to_bytes();
    if transcript.attestations.len() >= MAX_REVIEWERS || reviewers.contains(&signer) {
        return Err("too many attestations or reviewer already signed".into());
    }
    let message = attestation_message(digest, transcript.attestations.len(), previous, signer);
    transcript.attestations.push(Attestation {
        reviewer_public_key: hex::encode(signer),
        previous_entry_sha256: hex::encode(previous),
        signature: hex::encode(key.sign(&message).to_bytes()),
    });
    Ok(transcript)
}

type VerifiedChain = (BTreeSet<[u8; 32]>, [u8; 32]);

fn verify_chain(transcript: &Transcript, digest: [u8; 32]) -> CliResult<VerifiedChain> {
    if transcript.version != VERSION || transcript.manifest_sha256 != hex::encode(digest) {
        return Err(
            "transcript does not identify this exact manifest or uses an unsupported version"
                .into(),
        );
    }
    if transcript.attestations.len() > MAX_REVIEWERS {
        return Err("too many transcript reviewers".into());
    }
    let mut keys = BTreeSet::new();
    let mut previous = [0; 32];

    for (index, entry) in transcript.attestations.iter().enumerate() {
        let signer = decode_hex(&entry.reviewer_public_key)?;
        if !keys.insert(signer) {
            return Err("duplicate reviewer in transcript".into());
        }
        if entry.previous_entry_sha256 != hex::encode(previous) {
            return Err("broken attestation chain".into());
        }
        let signature = Signature::from_bytes(&decode_hex(&entry.signature)?);
        let message = attestation_message(digest, index, previous, signer);
        ReviewerKey::from_bytes(&signer)?
            .verify_strict(&message, &signature)
            .map_err(|_| "invalid reviewer signature")?;

        let mut hash = Sha256::new();
        hash.update(ATT_CHAIN_DOMAIN);
        hash.update(message);
        hash.update(signature.to_bytes());
        previous = hash.finalize().into();
    }
    Ok((keys, previous))
}

fn attestation_message(
    manifest: [u8; 32],
    index: usize,
    previous: [u8; 32],
    reviewer: [u8; 32],
) -> Vec<u8> {
    [
        ATT_SIGNATURE_DOMAIN,
        &manifest,
        &(index as u64).to_be_bytes(),
        &previous,
        &reviewer,
    ]
    .concat()
}

fn decode_hex<const N: usize>(value: &str) -> CliResult<[u8; N]> {
    let mut bytes = [0u8; N];
    hex::decode_to_slice(value, &mut bytes)?;
    if value != hex::encode(bytes) {
        return Err("expected canonical lowercase hex in ceremony document".into());
    }
    Ok(bytes)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256(bytes))
}
