use rand::rngs::OsRng;
use soroban_sdk::{testutils::{Address as _,EnvTestConfig,Ledger},Address,Bytes,BytesN,Env,Vec,U256};
use zyronix_bls_experiment::{Admission,BlsVerifier,BlsVerifierClient,Key,Policy,Proof,Relation};
use zyronix_bls_prover::{atlas::{self,AtlasWitness,ATLAS_ROWS},parse_field,Row,verifying_key};
use zyronix_capability_gate::{CapabilityGate,CapabilityGateClient,GateError};

fn bytes<const N:usize>(e:&Env,s:&str)->BytesN<N>{BytesN::from_array(e,&hex::decode(s).unwrap().try_into().unwrap())}
fn scalar(e:&Env,s:&str)->U256{U256::from_be_bytes(e,&Bytes::from_slice(e,&hex::decode(s).unwrap()))}

#[test]
fn genuine_proof_gates_real_downstream_state() { exercise(None,None); }

#[test]
#[ignore = "requires release issuer and gate WASM"]
fn release_wasm_certification_and_gate(){
    let issuer=std::fs::read(std::env::var("ZYRONIX_BLS_WASM").unwrap()).unwrap();
    let gate=std::fs::read(std::env::var("ZYRONIX_GATE_WASM").unwrap()).unwrap();
    exercise(Some(&issuer),Some(&gate));
}

fn exercise(issuer_wasm:Option<&[u8]>,gate_wasm:Option<&[u8]>){
    let mut e=Env::default();e.set_config(EnvTestConfig{capture_snapshot_at_drop:false});
    e.ledger().set_protocol_version(25);
    e.ledger().set_network_id(e.crypto().sha256(&Bytes::from_slice(&e,b"Test SDF Network ; September 2015")).to_array());
    e.ledger().set_sequence_number(100);
    e.cost_estimate().budget().reset_unlimited();e.mock_all_auths_allowing_non_root_auth();
    let admin=Address::generate(&e);let subject=Address::generate(&e);let other=Address::generate(&e);
    let issuer=match issuer_wasm{Some(w)=>e.register(w,(&admin,)),None=>e.register(BlsVerifier,(&admin,))};
    e.mock_all_auths();
    let c=BlsVerifierClient::new(&e,&issuer);
    let mut rows=[Row{features:[0,0],label:false};ATLAS_ROWS];rows[0].label=true;
    let witness=AtlasWitness{weights:[0,0],bias:0,threshold:1,rows,model_salt:format!("{:064x}",17),benchmark_salt:format!("{:064x}",19)};
    let pk=atlas::setup(&mut OsRng).unwrap();let vk=verifying_key(&pk);let commits=atlas::commitments(&witness).unwrap();
    let key=Key{alpha:bytes(&e,&vk.alpha),beta:bytes(&e,&vk.beta),gamma:bytes(&e,&vk.gamma),delta:bytes(&e,&vk.delta),
        ic:Vec::from_iter(&e,vk.ic.iter().map(|p|bytes(&e,p)))};
    let profile=c.admit(&Admission{relation:Relation::AtlasThreshold,model_owner:subject.clone(),benchmark_owner:Address::generate(&e),
        model_commitment:scalar(&e,&commits.model_commitment),benchmark_commitment:scalar(&e,&commits.benchmark_commitment),
        circuit_digest:BytesN::from_array(&e,&[1;32]),setup_digest:BytesN::from_array(&e,&[2;32]),key});
    let nonce=BytesN::from_array(&e,&[3;32]);
    let context=hex::encode(c.context(&profile,&subject,&nonce).to_be_bytes().iter().collect::<std::vec::Vec<u8>>());
    let ev=atlas::prove(&pk,&witness,parse_field(&context).unwrap(),12,&mut OsRng).unwrap();
    let proof=Proof{a:bytes(&e,&ev.proof.a),b:bytes(&e,&ev.proof.b),c:bytes(&e,&ev.proof.c)};
    let evidence=scalar(&e,&ev.evidence);
    if issuer_wasm.is_some(){e.cost_estimate().budget().reset_default();}
    let certificate=c.certify(&profile,&subject,&12,&evidence,&nonce,&proof);
    if let Some(w)=issuer_wasm{
        let res=e.cost_estimate().resources();
        println!("protocol=25 BLS certification wasm_bytes={} resources={res:?}",w.len());
        assert!((1..=100_000_000).contains(&res.instructions));
        assert!((1..=10_000_000).contains(&res.mem_bytes));
        e.cost_estimate().budget().reset_unlimited();
    }
    let policy=c.publish_policy(&Policy{profile:profile.clone(),minimum:12,max_age_ledgers:5});
    let strict=c.publish_policy(&Policy{profile:profile.clone(),minimum:13,max_age_ledgers:5});
    let deploy=|p:&BytesN<32>| match gate_wasm{Some(w)=>e.register(w,(&issuer,p)),None=>e.register(CapabilityGate,(&issuer,p))};
    let gate_id=deploy(&policy);let strict_id=deploy(&strict);
    let gate=CapabilityGateClient::new(&e,&gate_id);let stronger=CapabilityGateClient::new(&e,&strict_id);
    let action=BytesN::from_array(&e,&[5;32]);let next=BytesN::from_array(&e,&[6;32]);
    assert!(gate.authorized(&subject,&certificate));
    assert!(!gate.authorized(&other,&certificate));
    assert!(!stronger.authorized(&subject,&certificate));
    assert_eq!(gate.try_submit(&other,&certificate,&action),Err(Ok(GateError::Denied)));
    e.mock_auths(&[]);assert!(!matches!(gate.try_submit(&subject,&certificate,&action),Ok(Ok(()))));
    e.mock_all_auths();
    if gate_wasm.is_some(){e.cost_estimate().budget().reset_default();}
    gate.submit(&subject,&certificate,&action);
    if let Some(w)=gate_wasm{
        let res=e.cost_estimate().resources();println!("protocol=25 capability gate wasm_bytes={} resources={res:?}",w.len());
        assert!((1..=100_000_000).contains(&res.instructions));
        e.cost_estimate().budget().reset_unlimited();
    }
    assert_eq!(gate.receipt(&subject,&action).unwrap().certificate,certificate);
    assert_eq!(gate.try_submit(&subject,&certificate,&action),Err(Ok(GateError::Duplicate)));
    e.ledger().set_sequence_number(106);
    assert_eq!(gate.try_submit(&subject,&certificate,&next),Err(Ok(GateError::Denied)));
    // A fresh policy with a longer permitted age demonstrates revocation separately.
    let longer=c.publish_policy(&Policy{profile:profile.clone(),minimum:12,max_age_ledgers:20});
    let longer_id=deploy(&longer);let longer_gate=CapabilityGateClient::new(&e,&longer_id);
    assert!(longer_gate.authorized(&subject,&certificate));
    c.revoke(&certificate);
    assert_eq!(longer_gate.try_submit(&subject,&certificate,&next),Err(Ok(GateError::Denied)));
    assert!(gate.receipt(&subject,&action).is_some());
    e.ledger().set_network_id([0x33;32]);
    assert_eq!(gate.try_submit(&subject,&certificate,&next),Err(Ok(GateError::Network)));
}
