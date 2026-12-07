use serde_json::Value;
use soroban_sdk::{
    testutils::{EnvTestConfig, Ledger as _},
    Address, BytesN, Env, String, Vec, U256,
};
use zyronix_contract::{Artifact, Error, Profile, Proof, VerifyingKey, Zyronix, ZyronixClient};

const PROTOCOL_VERSION: u32 = 25;
const NETWORK_ID: [u8; 32] = [0x33; 32];
const FIXTURE_JSON: &str = include_str!("../../../circuits/fixtures/gnark-bn254/vector.json");
const FR_MODULUS: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

struct Fixture {
    contract: Address,
    subject: Address,
    profile_id: BytesN<32>,
    nonce: BytesN<32>,
    inputs: [U256; 5],
    score: u32,
    proof: Proof,
    key: VerifyingKey,
    non_subgroup: BytesN<128>,
}

impl Fixture {
    fn load(env: &Env) -> Self {
        let json: Value = serde_json::from_str(FIXTURE_JSON).unwrap();
        assert_eq!(json["format"], "zyronix-gnark-bn254-groth16-v1");
        let contract = Address::from_string(&String::from_str(env, text(&json["contract"])));
        let subject = Address::from_string(&String::from_str(env, text(&json["subject"])));
        let proof = &json["proof"];
        let key = &json["verifying_key"];
        let inputs = std::array::from_fn(|index| scalar(env, text(&json["public_inputs"][index])));
        let score = u32::from_str_radix(text(&json["public_inputs"][3]), 16).unwrap();
        Self {
            contract,
            subject,
            profile_id: BytesN::from_array(env, &[0x44; 32]),
            nonce: BytesN::from_array(env, &[0x55; 32]),
            inputs,
            score,
            proof: Proof {
                a: bytes(env, text(&proof["a"])),
                b: bytes(env, text(&proof["b"])),
                c: bytes(env, text(&proof["c"])),
            },
            key: VerifyingKey {
                alpha: bytes(env, text(&key["alpha"])),
                beta: bytes(env, text(&key["beta"])),
                gamma: bytes(env, text(&key["gamma"])),
                delta: bytes(env, text(&key["delta"])),
                ic: Vec::from_iter(
                    env,
                    key["ic"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| bytes(env, text(p))),
                ),
            },
            non_subgroup: bytes(env, text(&json["non_subgroup_g2"])),
        }
    }

    fn register(&self, env: &Env, wasm: Option<&[u8]>) -> Profile {
        if let Some(wasm) = wasm {
            env.register_at(&self.contract, wasm, (&self.subject,));
        } else {
            env.register_at(&self.contract, Zyronix, (&self.subject,));
        }

        let client = ZyronixClient::new(env, &self.contract);
        assert_eq!(
            client.context(&self.profile_id, &self.subject, &self.nonce),
            self.inputs[2]
        );
        let model = client.register_model(&Artifact {
            owner: self.subject.clone(),
            commitment: self.inputs[0].clone(),
        });
        let benchmark = client.register_benchmark(&Artifact {
            owner: self.subject.clone(),
            commitment: self.inputs[1].clone(),
        });
        Profile {
            model,
            benchmark,
            circuit: BytesN::from_array(env, &[0x66; 32]),
            key: self.key.clone(),
        }
    }

    fn certify(&self, client: &ZyronixClient<'_>) -> BytesN<32> {
        client.certify(
            &self.profile_id,
            &self.subject,
            &self.score,
            &self.inputs[4],
            &self.nonce,
            &self.proof,
        )
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn bytes<const N: usize>(env: &Env, value: &str) -> BytesN<N> {
    let mut output = [0; N];
    hex::decode_to_slice(value, &mut output).unwrap();
    BytesN::from_array(env, &output)
}

fn scalar(env: &Env, value: &str) -> U256 {
    U256::from_be_bytes(env, &bytes::<32>(env, value).into())
}

fn test_env() -> Env {
    let mut env = Env::default();
    env.set_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.ledger().set_network_id(NETWORK_ID);
    env.ledger().set_protocol_version(PROTOCOL_VERSION);
    env.ledger().set_sequence_number(100);
    // The addresses belong to the fixture; authorization is tested separately.
    env.mock_all_auths();
    env
}

#[test]
fn independent_gnark_vector_and_invalid_inputs() {
    check_vectors(None);
}

fn check_vectors(wasm: Option<&[u8]>) {
    let env = test_env();
    let fixture = Fixture::load(&env);
    let client = ZyronixClient::new(&env, &fixture.contract);
    let profile = fixture.register(&env, wasm);

    // The canonical top field element is one of the fixture's public inputs.
    let modulus = scalar(&env, FR_MODULUS);
    assert_eq!(fixture.inputs[0], modulus.sub(&U256::from_u32(&env, 1)));
    assert_eq!(
        client.try_register_model(&Artifact {
            owner: fixture.subject.clone(),
            commitment: modulus.clone(),
        }),
        Err(Ok(Error::InvalidField))
    );

    let invalid_profile_id = BytesN::from_array(&env, &[0x77; 32]);
    let mut invalid_profile = profile.clone();
    invalid_profile.key.beta = fixture.non_subgroup.clone();
    assert!(client
        .try_register_profile(&invalid_profile_id, &invalid_profile)
        .is_err());
    assert!(client.profile(&invalid_profile_id).is_none());

    client.register_profile(&fixture.profile_id, &profile);
    assert_eq!(
        client.try_certify(
            &fixture.profile_id,
            &fixture.subject,
            &fixture.score,
            &modulus,
            &fixture.nonce,
            &fixture.proof,
        ),
        Err(Ok(Error::InvalidField))
    );

    // CAP-0074 encodes each Fp2 coordinate as big-endian c1 || c0.
    let proof_g2 = fixture.proof.b.to_array();
    let mut swapped_limbs = [0; 128];
    for (source, target) in proof_g2
        .chunks_exact(64)
        .zip(swapped_limbs.chunks_exact_mut(64))
    {
        target[..32].copy_from_slice(&source[32..]);
        target[32..].copy_from_slice(&source[..32]);
    }
    let mut altered = fixture.proof.clone();
    let reject_proof = |proof| {
        assert!(client
            .try_certify(
                &fixture.profile_id,
                &fixture.subject,
                &fixture.score,
                &fixture.inputs[4],
                &fixture.nonce,
                &proof,
            )
            .is_err());
    };
    altered.b = BytesN::from_array(&env, &swapped_limbs);
    reject_proof(altered.clone());
    altered.b = fixture.non_subgroup.clone();
    reject_proof(altered.clone());
    altered.b = BytesN::from_array(&env, &[0xff; 128]);
    reject_proof(altered.clone());
    altered.b = BytesN::from_array(&env, &[0; 128]);
    reject_proof(altered);

    assert_eq!(
        client.try_certify(
            &fixture.profile_id,
            &fixture.subject,
            &(fixture.score - 1),
            &fixture.inputs[4],
            &fixture.nonce,
            &fixture.proof,
        ),
        Err(Ok(Error::InvalidProof))
    );
    env.ledger().set_network_id([0x34; 32]);
    assert_eq!(
        client.try_certify(
            &fixture.profile_id,
            &fixture.subject,
            &fixture.score,
            &fixture.inputs[4],
            &fixture.nonce,
            &fixture.proof,
        ),
        Err(Ok(Error::InvalidProof))
    );
    env.ledger().set_network_id(NETWORK_ID);
    let certificate = client.certificate(&fixture.certify(&client)).unwrap();
    assert_eq!(certificate.score, fixture.score);
    assert_eq!(certificate.subject, fixture.subject);
}

#[test]
#[ignore = "requires the release WASM in ZYRONIX_CONTRACT_WASM"]
fn wasm_resource_regression() {
    let path = std::env::var_os("ZYRONIX_CONTRACT_WASM").expect("set ZYRONIX_CONTRACT_WASM");
    let wasm = std::fs::read(path).expect("read release contract WASM");
    let env = test_env();
    let fixture = Fixture::load(&env);
    let client = ZyronixClient::new(&env, &fixture.contract);
    let profile = fixture.register(&env, Some(&wasm));

    client.register_profile(&fixture.profile_id, &profile);
    assert_resources(&env, "register_profile", 28_000_000, 2_000_000);
    let certificate = fixture.certify(&client);
    assert_resources(&env, "certify", 42_000_000, 2_000_000);
    assert_eq!(
        client.certificate(&certificate).unwrap().score,
        fixture.score
    );
    println!("protocol={PROTOCOL_VERSION} wasm_bytes={}", wasm.len());

    check_vectors(Some(&wasm));
}

fn assert_resources(env: &Env, operation: &str, instruction_ceiling: i64, memory_ceiling: i64) {
    let res = env.cost_estimate().resources();
    println!("protocol={PROTOCOL_VERSION} operation={operation} {res:?}");
    assert!((1..=instruction_ceiling).contains(&res.instructions));
    assert!((1..=memory_ceiling).contains(&res.mem_bytes));
    assert_eq!(res.disk_read_bytes, 0, "fixture entries must be live");
    assert_eq!(
        res.persistent_entry_rent_bumps, 1,
        "expected one new persistent ledger entry"
    );
}
