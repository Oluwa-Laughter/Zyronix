use rand::rngs::OsRng;
use soroban_sdk::{testutils::{Ledger, EnvTestConfig, Address as _}, Address, Bytes, BytesN, Env, Vec, U256};
use zyronix_bls_experiment::{BlsVerifier,BlsVerifierClient,Key,Proof};
use zyronix_bls_prover::{atlas::{self,AtlasWitness,ATLAS_ROWS},Row,verifying_key};
use ark_bls12_381::Fr;
fn bytes<const N:usize>(e:&Env,s:&str)->BytesN<N>{
    let a:[u8;N]=hex::decode(s).unwrap().try_into().unwrap();
    BytesN::from_array(e,&a)
}
fn scalar(e:&Env,s:&str)->U256{
    U256::from_be_bytes(e,&Bytes::from_slice(e,&hex::decode(s).unwrap()))
}
#[test]
fn atlas_shared_native_verifier() {
    let mut e=Env::default();
    e.set_config(EnvTestConfig{capture_snapshot_at_drop:false});
    e.ledger().set_protocol_version(25);
    e.ledger().set_network_id([0x33;32]);
    e.cost_estimate().budget().reset_unlimited();
    e.mock_all_auths();
    let mut rows=[Row{features:[0,0],label:false};ATLAS_ROWS];
    rows[0].label=true;
    let w=AtlasWitness{weights:[0,0],bias:0,threshold:1,rows,
        model_salt:format!("{:064x}",17),benchmark_salt:format!("{:064x}",19)};
    let pk=atlas::setup(&mut OsRng).unwrap();
    let ev=atlas::prove(&pk,&w,Fr::from(7u64),12,&mut OsRng).unwrap();
    let k=verifying_key(&pk);
    let mut ic=Vec::new(&e);
    for p in &k.ic {ic.push_back(bytes(&e,p));}
    let key=Key{alpha:bytes(&e,&k.alpha),beta:bytes(&e,&k.beta),gamma:bytes(&e,&k.gamma),delta:bytes(&e,&k.delta),ic};
    let proof=Proof{a:bytes(&e,&ev.proof.a),b:bytes(&e,&ev.proof.b),c:bytes(&e,&ev.proof.c)};
    let inputs=soroban_sdk::vec![&e,scalar(&e,&ev.model_commitment),scalar(&e,&ev.benchmark_commitment),scalar(&e,&ev.context),U256::from_u32(&e,12),scalar(&e,&ev.evidence)];
    let id=e.register(BlsVerifier,(&Address::generate(&e),));
    let c=BlsVerifierClient::new(&e,&id);
    assert!(c.verify_atlas(&key,&proof,&inputs));
    assert!(!c.verify_ref(&key,&proof,&inputs));
    for i in 0..5{
        let mut changed=inputs.clone();
        changed.set(i,changed.get_unchecked(i).add(&U256::from_u32(&e,1)));
        assert!(!c.verify_atlas(&key,&proof,&changed));
    }
    assert!(atlas::prove(&pk,&w,Fr::from(7u64),16,&mut OsRng).is_err());
    let public=e.crypto().sha256(&Bytes::from_slice(&e,b"Public Global Stellar Network ; September 2015")).to_array();
    e.ledger().set_network_id(public);
    assert!(!c.verify_atlas(&key,&proof,&inputs));
}
