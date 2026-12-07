extern crate std;

use rand::{rngs::StdRng, SeedableRng};
use soroban_sdk::{
    symbol_short,
    testutils::{Address as _, EnvTestConfig, Ledger as _, MockAuth, MockAuthInvoke},
    vec, Address, BytesN, Env, IntoVal, U256,
};
use std::sync::OnceLock;
use zyronix_prover::{commitments, parse_field, prove, setup, verifying_key, Row, Witness};

use super::*;

#[contract]
struct Agent;

#[contractimpl]
impl Agent {
    pub fn __constructor(env: Env, owner: Address) {
        env.storage()
            .instance()
            .set(&symbol_short!("owner"), &owner);
    }

    pub fn submit(
        env: Env,
        verifier: Address,
        profile: BytesN<32>,
        score: u32,
        evidence: U256,
        nonce: BytesN<32>,
        proof: Proof,
    ) -> BytesN<32> {
        let owner: Address = env
            .storage()
            .instance()
            .get(&symbol_short!("owner"))
            .unwrap();
        owner.require_auth();
        zyronix_sdk::ZyronixClient::new(&env, &verifier).certify(
            &profile,
            &env.current_contract_address(),
            &score,
            &evidence,
            &nonce,
            &proof,
        )
    }
}

fn bytes<const N: usize>(env: &Env, value: &str) -> BytesN<N> {
    let mut result = [0; N];
    hex::decode_to_slice(value, &mut result).unwrap();
    BytesN::from_array(env, &result)
}

fn scalar(env: &Env, value: &str) -> U256 {
    U256::from_be_bytes(env, &bytes::<32>(env, value).into())
}

type TestKey = ark_groth16::ProvingKey<ark_bn254::Bn254>;

fn fixture() -> &'static (Witness, TestKey) {
    // The seeded ceremony is restricted to this host test.
    static DATA: OnceLock<(Witness, TestKey)> = OnceLock::new();
    DATA.get_or_init(|| {
        let key = setup(&mut StdRng::seed_from_u64(2047)).unwrap();
        (
            Witness {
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
                model_salt: std::format!("{:064x}", 17),
                benchmark_salt: std::format!("{:064x}", 19),
            },
            key,
        )
    })
}

fn key(env: &Env, vk: &zyronix_prover::VerifyingKey) -> VerifyingKey {
    let mut ic = vec![env];
    for point in &vk.ic {
        ic.push_back(bytes(env, point));
    }
    VerifyingKey {
        alpha: bytes(env, &vk.alpha),
        beta: bytes(env, &vk.beta),
        gamma: bytes(env, &vk.gamma),
        delta: bytes(env, &vk.delta),
        ic,
    }
}

#[test]
fn genuine_proof_lifecycle_and_rejections() {
    let mut env = Env::default();
    env.set_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.cost_estimate().budget().reset_unlimited();
    env.mock_all_auths();
    env.ledger().set_sequence_number(100);
    let admin = Address::generate(&env);
    let owner = Address::generate(&env);
    let subject = env.register(Agent, (&owner,));
    let other = Address::generate(&env);
    let contract = env.register(Zyronix, (&admin,));
    let client = ZyronixClient::new(&env, &contract);
    let (witness, proving_key) = fixture();
    let commitments = commitments(witness).unwrap();
    let artifact = |value| Artifact {
        owner: owner.clone(),
        commitment: scalar(&env, value),
    };
    let model = client.register_model(&artifact(&commitments.model_commitment));
    assert_eq!(
        client.try_register_model(&artifact(&commitments.model_commitment)),
        Err(Ok(Error::Duplicate))
    );
    let benchmark = client.register_benchmark(&artifact(&commitments.benchmark_commitment));
    let profile_id = BytesN::from_array(&env, &[2; 32]);
    let profile = Profile {
        model,
        benchmark,
        circuit: BytesN::from_array(&env, &[3; 32]),
        key: key(&env, &verifying_key(proving_key)),
    };
    let mut invalid_key = profile.clone();
    invalid_key.key.ic.pop_back_unchecked();
    assert_eq!(
        client.try_register_profile(&profile_id, &invalid_key),
        Err(Ok(Error::InvalidKey))
    );
    client.register_profile(&profile_id, &profile);
    let nonce = BytesN::from_array(&env, &[7; 32]);
    let context = client.context(&profile_id, &subject, &nonce);
    let context_hex = hex::encode(
        BytesN::<32>::try_from(context.to_be_bytes())
            .unwrap()
            .to_array(),
    );
    let evaluation = prove(
        proving_key,
        witness,
        parse_field(&context_hex).unwrap(),
        &mut StdRng::seed_from_u64(29),
    )
    .unwrap();
    let proof = Proof {
        a: bytes(&env, &evaluation.proof.a),
        b: bytes(&env, &evaluation.proof.b),
        c: bytes(&env, &evaluation.proof.c),
    };
    let evidence = scalar(&env, &evaluation.evidence);
    assert_eq!(evaluation.score, 4);
    let original_network = env.ledger().network_id().to_array();
    env.ledger().set_network_id([42; 32]);
    assert_eq!(
        client.try_certify(&profile_id, &subject, &4, &evidence, &nonce, &proof),
        Err(Ok(Error::InvalidProof))
    );
    env.ledger().set_network_id(original_network);
    assert_eq!(
        client.try_certify(&profile_id, &subject, &3, &evidence, &nonce, &proof),
        Err(Ok(Error::InvalidProof))
    );
    assert_eq!(
        client.try_certify(&profile_id, &other, &4, &evidence, &nonce, &proof),
        Err(Ok(Error::InvalidProof))
    );
    assert_eq!(
        client.try_certify(
            &profile_id,
            &subject,
            &4,
            &evidence,
            &BytesN::from_array(&env, &[9; 32]),
            &proof
        ),
        Err(Ok(Error::InvalidProof))
    );
    let second_contract = env.register(Zyronix, (&admin,));
    let second = ZyronixClient::new(&env, &second_contract);
    second.register_model(&artifact(&commitments.model_commitment));
    second.register_benchmark(&artifact(&commitments.benchmark_commitment));
    second.register_profile(&profile_id, &profile);
    assert_eq!(
        second.try_certify(&profile_id, &subject, &4, &evidence, &nonce, &proof),
        Err(Ok(Error::InvalidProof))
    );
    let modulus = scalar(
        &env,
        "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
    );
    assert_eq!(
        client.try_certify(&profile_id, &subject, &4, &modulus, &nonce, &proof),
        Err(Ok(Error::InvalidField))
    );
    let mut infinity = proof.clone();
    infinity.b = BytesN::from_array(&env, &[0; 128]);
    assert_eq!(
        client.try_certify(&profile_id, &subject, &4, &evidence, &nonce, &infinity),
        Err(Ok(Error::InvalidProof))
    );
    let mut malformed = proof.clone();
    malformed.b = BytesN::from_array(&env, &[255; 128]);
    assert!(client
        .try_certify(&profile_id, &subject, &4, &evidence, &nonce, &malformed)
        .is_err());

    env.mock_auths(&[]);
    assert!(client
        .try_certify(&profile_id, &subject, &4, &evidence, &nonce, &proof)
        .is_err());
    let agent = AgentClient::new(&env, &subject);
    let args = (&contract, &profile_id, 4u32, &evidence, &nonce, &proof).into_val(&env);
    let certificate = agent
        .mock_auths(&[MockAuth {
            address: &owner,
            invoke: &MockAuthInvoke {
                contract: &subject,
                fn_name: "submit",
                args,
                sub_invokes: &[],
            },
        }])
        .submit(&contract, &profile_id, &4, &evidence, &nonce, &proof);
    env.mock_all_auths();
    assert_eq!(
        client.try_certify(&profile_id, &subject, &4, &evidence, &nonce, &proof),
        Err(Ok(Error::Duplicate))
    );
    let stored = client.certificate(&certificate).unwrap();
    assert_eq!(stored.issued_at, 100);
    assert_eq!(stored.subject, subject);
    let policy_id = BytesN::from_array(&env, &[4; 32]);
    let mut policy = Policy {
        profile: profile_id.clone(),
        min_score: 4,
        max_age_ledgers: 10,
        active: true,
    };
    client.set_policy(&policy_id, &policy);
    assert!(client.satisfies(&policy_id, &certificate, &subject));
    assert!(client.satisfies_version(&policy_id, &1, &certificate, &subject));
    assert!(!client.satisfies(&policy_id, &certificate, &other));
    env.ledger()
        .set_network_id(crate::network::PUBLIC_NETWORK_ID);
    assert_eq!(
        client.try_register_profile(&profile_id, &profile),
        Err(Ok(Error::UnsupportedNetwork))
    );
    assert_eq!(
        client.try_certify(&profile_id, &subject, &4, &evidence, &nonce, &proof),
        Err(Ok(Error::UnsupportedNetwork))
    );
    assert!(!client.satisfies(&policy_id, &certificate, &subject));
    assert!(!client.satisfies_version(&policy_id, &1, &certificate, &subject));
    env.ledger().set_network_id(original_network);
    env.ledger().set_sequence_number(110);
    assert!(client.satisfies(&policy_id, &certificate, &subject));
    env.ledger().set_sequence_number(111);
    assert!(!client.satisfies(&policy_id, &certificate, &subject));
    policy.max_age_ledgers = 20;
    client.set_policy(&policy_id, &policy);
    assert!(client.satisfies(&policy_id, &certificate, &subject));
    policy.active = false;
    client.set_policy(&policy_id, &policy);
    assert!(!client.satisfies(&policy_id, &certificate, &subject));
    policy.active = true;
    client.set_policy(&policy_id, &policy);
    client.revoke(&certificate);
    assert!(client.certificate(&certificate).unwrap().revoked);
    assert!(!client.satisfies(&policy_id, &certificate, &subject));
    client.disable_profile(&profile_id);
    assert!(!client.profile_active(&profile_id));
    assert_eq!(
        client.try_certify(&profile_id, &subject, &4, &evidence, &nonce, &proof),
        Err(Ok(Error::DisabledProfile))
    );
}

#[test]
fn writes_reject_missing_authorization() {
    let mut env = Env::default();
    env.set_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract = env.register(Zyronix, (&admin,));
    let client = ZyronixClient::new(&env, &contract);
    env.mock_auths(&[]);
    let artifact = Artifact {
        owner: admin,
        commitment: U256::from_u32(&env, 1),
    };
    assert!(client.try_register_model(&artifact).is_err());
    assert!(client
        .try_disable_profile(&BytesN::from_array(&env, &[1; 32]))
        .is_err());
}

#[test]
fn atlas_threshold_proof_native_host_interoperability() {
    use zyronix_prover::atlas::{self, AtlasWitness, ATLAS_ROWS};
    let mut env = Env::default();
    env.set_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.cost_estimate().budget().reset_unlimited();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract = env.register(Zyronix, (&admin,));
    let mut rows = [Row {
        features: [0, 0],
        label: false,
    }; ATLAS_ROWS];
    rows[0].label = true; // 15 correct; prove only a threshold of 12.
    let witness = AtlasWitness {
        weights: [0, 0],
        bias: 0,
        threshold: 1,
        rows,
        model_salt: std::format!("{:064x}", 17),
        benchmark_salt: std::format!("{:064x}", 19),
    };
    let pk = atlas::setup(&mut StdRng::seed_from_u64(701)).unwrap();
    let context_hex = std::format!("{:064x}", 7);
    let e = atlas::prove(
        &pk,
        &witness,
        parse_field(&context_hex).unwrap(),
        12,
        &mut StdRng::seed_from_u64(702),
    )
    .unwrap();
    let vk = key(&env, &verifying_key(&pk));
    let proof = Proof {
        a: bytes(&env, &e.proof.a),
        b: bytes(&env, &e.proof.b),
        c: bytes(&env, &e.proof.c),
    };
    let inputs = [
        scalar(&env, &e.model_commitment),
        scalar(&env, &e.benchmark_commitment),
        scalar(&env, &e.context),
        U256::from_u32(&env, e.minimum_correct),
        scalar(&env, &e.evidence),
    ];
    env.as_contract(&contract, || {
        assert!(verifier::validate_key(&env, &vk).is_ok());
        assert_eq!(verifier::verify(&env, &vk, &proof, &inputs), Ok(true));
        let mut altered = inputs.clone();
        altered[3] = U256::from_u32(&env, 13);
        assert_eq!(verifier::verify(&env, &vk, &proof, &altered), Ok(false));
    });
}
