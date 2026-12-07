use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Output},
};

use ark_serialize::CanonicalSerialize;
use ed25519_dalek::SigningKey;
use rand::{rngs::StdRng, SeedableRng};
use serde_json::{json, Value};

use zyronix_prover::{setup, verifying_key, Row, Witness};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("zyronix-ceremony-{:016x}", rand::random::<u64>()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn write(&self, path: &str, data: &[u8]) {
        fs::write(self.0.join(path), data).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_zyronix-prover"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap()
    }

    fn success(&self, args: &[&str]) -> Vec<u8> {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn failure(&self, args: &[&str], expected: &str) {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} succeeded");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn verifies_development_fixture_and_rejects_changed_circuit_keys_and_reviews() {
    let dir = Scratch::new();
    let pk = setup(&mut StdRng::seed_from_u64(137)).unwrap();
    let mut pk_bytes = Vec::new();
    pk.serialize_compressed(&mut pk_bytes).unwrap();
    let vk = serde_json::to_vec(&verifying_key(&pk)).unwrap();
    dir.write("proving-key", &pk_bytes);
    dir.write("verification-key.json", &vk);
    let manifest = dir.success(&[
        "ceremony",
        "manifest",
        "proving-key",
        "verification-key.json",
    ]);
    dir.write("manifest.json", &manifest);
    let mut parsed: Value = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(parsed["version"], 1);
    assert_eq!(parsed["classification"], "development-provenance");
    assert_eq!(parsed["build"]["r1cs"]["instances"], 6);
    assert_eq!(parsed["build"]["r1cs"]["witnesses"], 1630);
    assert_eq!(parsed["build"]["r1cs"]["constraints"], 1636);
    assert_eq!(
        parsed["build"]["r1cs"]["sha256"],
        "76dd0f6e279723ea95018e6d4c4a99d5a87031f938e035aa7cd83b7ebfb2500e",
    );

    let keys = [
        SigningKey::from_bytes(&[37; 32]),
        SigningKey::from_bytes(&[42; 32]),
    ];
    for (path, key) in ["a.secret", "b.secret"].into_iter().zip(&keys) {
        dir.write(path, key.as_bytes());
    }
    let trust = json!({
        "version": 1,
        "threshold": 2,
        "reviewer_public_keys": keys.map(|key| hex::encode(key.verifying_key().to_bytes())),
    });
    dir.write("trust.json", &serde_json::to_vec(&trust).unwrap());

    let base_attest = [
        "ceremony",
        "attest",
        "manifest.json",
        "proving-key",
        "verification-key.json",
    ];
    let first = dir.success(&[&base_attest[..], &["a.secret"]].concat());
    dir.write("first.json", &first);
    let second = dir.success(&[&base_attest[..], &["b.secret", "first.json"]].concat());
    dir.write("transcript.json", &second);
    dir.failure(
        &[&base_attest[..], &["a.secret", "first.json"]].concat(),
        "already signed",
    );

    let verify = [
        "ceremony",
        "verify",
        "manifest.json",
        "transcript.json",
        "trust.json",
        "proving-key",
        "verification-key.json",
    ];
    let report: Value = serde_json::from_slice(&dir.success(&verify)).unwrap();
    assert_eq!(report["verified_reviewers"], 2);
    assert_eq!(report["r1cs_sha256"], parsed["build"]["r1cs"]["sha256"]);
    assert_eq!(report["valid"], true);

    let mut one_review = verify;
    one_review[3] = "first.json";
    dir.failure(&one_review, "quorum has not been reached");

    // The manifest's exact bytes are signed. A different local R1CS identifier also
    // fails before a reviewer can sign it.
    parsed["build"]["r1cs"]["sha256"] = json!("00".repeat(32));
    dir.write("manifest.json", &serde_json::to_vec(&parsed).unwrap());
    dir.failure(&verify, "transcript does not identify this exact manifest");
    dir.failure(
        &[&base_attest[..], &["a.secret"]].concat(),
        "manifest does not match this circuit",
    );
    dir.write("manifest.json", &manifest);

    let mut broken: Value = serde_json::from_slice(&second).unwrap();
    broken["attestations"][1]["signature"] = json!("00".repeat(64));
    dir.write("transcript.json", &serde_json::to_vec(&broken).unwrap());
    dir.failure(&verify, "invalid reviewer signature");
    dir.write("transcript.json", &second);

    let mut changed = pk_bytes.clone();
    changed[0] ^= 1;
    dir.write("proving-key", &changed);
    dir.failure(&verify, "proving key SHA-256 does not match");
    dir.write("proving-key", &pk_bytes);

    let mut altered: Value = serde_json::from_slice(&vk).unwrap();
    altered["alpha"] = json!("00".repeat(64));
    dir.write(
        "verification-key.json",
        &serde_json::to_vec(&altered).unwrap(),
    );
    dir.failure(&verify, "verification key SHA-256 does not match");
    dir.failure(
        &[
            "ceremony",
            "manifest",
            "proving-key",
            "verification-key.json",
        ],
        "differs from the proving key",
    );
    dir.write("verification-key.json", &vk);

    let witness = Witness {
        weights: [2, 3],
        bias: 1,
        threshold: 10,
        rows: [
            Row {
                features: [1, 1],
                label: false,
            },
            Row {
                features: [3, 1],
                label: true,
            },
            Row {
                features: [0, 4],
                label: true,
            },
            Row {
                features: [0, 0],
                label: false,
            },
        ],
        model_salt: format!("{:064x}", 11),
        benchmark_salt: format!("{:064x}", 19),
    };
    dir.write("witness.secret", &serde_json::to_vec(&witness).unwrap());
    let context = format!("{:064x}", 42);
    let prove = ["prove", "proving-key", "witness.secret", &context];
    let evaluation = dir.success(&prove);
    dir.write("evaluation.json", &evaluation);
    let offline = ["verify", "verification-key.json", "evaluation.json"];
    let verdict: Value = serde_json::from_slice(&dir.success(&offline)).unwrap();
    assert_eq!(verdict["valid"], true);
    let mut tampered: Value = serde_json::from_slice(&evaluation).unwrap();
    assert_eq!(tampered["score"], 4);
    tampered["score"] = json!(3);
    dir.write("evaluation.json", &serde_json::to_vec(&tampered).unwrap());
    dir.failure(&offline, "does not verify for the supplied public inputs");
    tampered["evidence"] = json!("ff".repeat(32));
    dir.write("evaluation.json", &serde_json::to_vec(&tampered).unwrap());
    dir.failure(&offline, "non-canonical BN254 Fr value");

    let first_length = 32 + 3 * 64;
    pk_bytes[first_length..first_length + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    dir.write("proving-key", &pk_bytes);
    dir.failure(&prove, "proving key shape differs from selected relation");
}

#[test]
fn writes_signer_as_private_and_declines_to_overwrite() {
    let dir = Scratch::new();
    let args = ["ceremony", "new-signer", "private.secret"];
    let public = dir.success(&args);
    let file = dir.0.join("private.secret");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let key = SigningKey::from_bytes(&fs::read(&file).unwrap().try_into().unwrap());
    assert_eq!(
        std::str::from_utf8(&public).unwrap().trim(),
        hex::encode(key.verifying_key().to_bytes())
    );
    dir.failure(&args, "File exists");
}
