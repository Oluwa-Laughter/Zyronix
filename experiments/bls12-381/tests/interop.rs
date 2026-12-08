mod support;
use soroban_sdk::{testutils::{Ledger, EnvTestConfig, Address as _}, Address, Bytes, BytesN, Env, Vec, U256};
use zyronix_bls_experiment::{BlsVerifier,BlsVerifierClient,Key,Proof};

fn bytes<const N: usize>(env: &Env, hexstr: &str) -> BytesN<N> {
    let a: [u8; N] = hex::decode(hexstr).unwrap().try_into().unwrap();
    BytesN::from_array(env,&a)
}
fn scalar(env:&Env,s:&str)->U256 {
    U256::from_be_bytes(env,&Bytes::from_slice(env,&hex::decode(s).unwrap()))
}
fn artifacts(env:&Env,v:&support::Vector)->(Key,Proof,Vec<U256>) {
    let k=&v.key;let e=&v.evaluation;
    let mut ic=Vec::new(env);
    for p in &k.ic {ic.push_back(bytes(env,p));}
    let key=Key{alpha:bytes(env,&k.alpha),beta:bytes(env,&k.beta),
        gamma:bytes(env,&k.gamma),delta:bytes(env,&k.delta),ic};
    let proof=Proof{a:bytes(env,&e.proof.a),b:bytes(env,&e.proof.b),c:bytes(env,&e.proof.c)};
    let inputs=soroban_sdk::vec![env,scalar(env,&e.model_commitment),scalar(env,&e.benchmark_commitment),
        scalar(env,&e.context),U256::from_u32(env,e.score),scalar(env,&e.evidence)];
    (key,proof,inputs)
}
fn test_env() -> Env {
    let mut env=Env::default();
    env.set_config(EnvTestConfig { capture_snapshot_at_drop:false });
    env.ledger().set_protocol_version(25);
    env.ledger().set_network_id([0x33;32]);
    env
}
#[test]
fn genuine_proof_native_host() {
    let env=test_env();
    env.cost_estimate().budget().reset_unlimited();
    env.mock_all_auths();
    let id=env.register(BlsVerifier,(&Address::generate(&env),));
    let client=BlsVerifierClient::new(&env,&id);
    let vector=support::generate(&support::sample(),ark_bls12_381::Fr::from(1u64));
    let (key,proof,inputs)=artifacts(&env,&vector);
    assert!(client.verify_ref(&key,&proof,&inputs));
    for i in 0..5 {
        let mut altered=inputs.clone();
        let x=if i==3 {U256::from_u32(&env,3)} else {altered.get_unchecked(i).add(&U256::from_u32(&env,1))};
        altered.set(i,x);
        assert!(!client.verify_ref(&key,&proof,&altered),"input {i}");
    }
    let mut malformed=proof.clone();
    malformed.a=BytesN::from_array(&env,&[0;96]);
    assert!(!client.verify_ref(&key,&malformed,&inputs));
    let mut inf=[0;96];inf[0]=0x40;
    malformed.a=BytesN::from_array(&env,&inf);
    assert!(!client.verify_ref(&key,&malformed,&inputs));
    let mut bad=inputs.clone();
    bad.set(0,U256::from_parts(&env,0x73eda753299d7d48,0x3339d80809a1d805,0x53bda402fffe5bfe,0xffffffff00000001));
    assert!(!client.verify_ref(&key,&proof,&bad));
    let mut wrong=key.clone();
    wrong.alpha=proof.a.clone();
    assert!(!client.verify_ref(&wrong,&proof,&inputs));
    let mut non_subgroup=[0u8;96];non_subgroup[95]=2;
    malformed.a=BytesN::from_array(&env,&non_subgroup);
    // A rejected malformed point may return false or cause a host error.
    assert!(!matches!(client.try_verify_ref(&key,&malformed,&inputs),Ok(Ok(true))));
    let network=env.crypto().sha256(&Bytes::from_slice(&env,b"Public Global Stellar Network ; September 2015")).to_array();
    env.ledger().set_network_id(network);
    assert!(!client.verify_ref(&key,&proof,&inputs));
}

#[test]
#[ignore = "requires release WASM and public vector"]
fn release_wasm() {
    let env=test_env();
    let wasm=std::fs::read(std::env::var("ZYRONIX_BLS_WASM").unwrap()).unwrap();
    let vector:support::Vector=serde_json::from_str(&std::fs::read_to_string(std::env::var("ZYRONIX_BLS_VECTOR").unwrap()).unwrap()).unwrap();
    env.cost_estimate().budget().reset_unlimited();
    env.mock_all_auths_allowing_non_root_auth();
    let id=env.register(wasm.as_slice(),(&Address::generate(&env),));
    let client=BlsVerifierClient::new(&env,&id);
    let (key,proof,inputs)=artifacts(&env,&vector);
    env.cost_estimate().budget().reset_default();
    assert!(client.verify_ref(&key,&proof,&inputs));
    let res=env.cost_estimate().resources();
    println!("protocol=25 BLS release WASM bytes={} resources={res:?}", wasm.len());
    assert!((1..=100_000_000).contains(&res.instructions));
    assert!((1..=10_000_000).contains(&res.mem_bytes));
    let mut altered=inputs.clone();
    altered.set(3,U256::from_u32(&env,3));
    assert!(!client.verify_ref(&key,&proof,&altered));
}
