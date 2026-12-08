use rand::rngs::OsRng;
use soroban_sdk::{testutils::{Address as _, EnvTestConfig, Ledger}, Address, Bytes, BytesN, Env, Vec, U256};
use zyronix_bls_experiment::{Admission,BlsVerifier,BlsVerifierClient,Key,Policy,Proof,RegistryError,Relation};
use zyronix_bls_prover::{atlas::{self,AtlasWitness,ATLAS_ROWS},parse_field,Row,verifying_key};
fn bytes<const N:usize>(e:&Env,s:&str)->BytesN<N>{BytesN::from_array(e,&hex::decode(s).unwrap().try_into().unwrap())}
fn scalar(e:&Env,s:&str)->U256{U256::from_be_bytes(e,&Bytes::from_slice(e,&hex::decode(s).unwrap()))}
#[test]
fn admitted_threshold_certificate_is_bound_and_revocable(){
    let mut e=Env::default();e.set_config(EnvTestConfig{capture_snapshot_at_drop:false});
    e.ledger().set_protocol_version(25);e.ledger().set_network_id(e.crypto().sha256(&Bytes::from_slice(&e,b"Test SDF Network ; September 2015")).to_array());e.ledger().set_sequence_number(10);
    e.cost_estimate().budget().reset_unlimited();e.mock_all_auths();
    let admin=Address::generate(&e);let subject=Address::generate(&e);let other=Address::generate(&e);
    let id=e.register(BlsVerifier,(&admin,));let c=BlsVerifierClient::new(&e,&id);
    let mut rows=[Row{features:[0,0],label:false};ATLAS_ROWS];rows[0].label=true;
    let w=AtlasWitness{weights:[0,0],bias:0,threshold:1,rows,model_salt:format!("{:064x}",17),benchmark_salt:format!("{:064x}",19)};
    let pk=atlas::setup(&mut OsRng).unwrap();let vk=verifying_key(&pk);let commits=atlas::commitments(&w).unwrap();
    let key=Key{alpha:bytes(&e,&vk.alpha),beta:bytes(&e,&vk.beta),gamma:bytes(&e,&vk.gamma),delta:bytes(&e,&vk.delta),ic:Vec::from_iter(&e,vk.ic.iter().map(|p|bytes(&e,p)))};
    let admission=Admission{relation:Relation::AtlasThreshold,model_owner:Address::generate(&e),benchmark_owner:Address::generate(&e),
        model_commitment:scalar(&e,&commits.model_commitment),benchmark_commitment:scalar(&e,&commits.benchmark_commitment),
        circuit_digest:BytesN::from_array(&e,&[1;32]),setup_digest:BytesN::from_array(&e,&[2;32]),key};
    // No auth means an actual host denial, not acceptance.
    e.mock_auths(&[]);
    assert!(!matches!(c.try_admit(&admission),Ok(Ok(_))));
    e.mock_all_auths();
    let pid=c.admit(&admission);
    assert_eq!(c.try_admit(&admission),Err(Ok(RegistryError::Duplicate)));
    let nonce=BytesN::from_array(&e,&[3;32]);let wrong=BytesN::from_array(&e,&[4;32]);
    let context=c.context(&pid,&subject,&nonce);
    let raw=context.to_be_bytes();let context_hex=hex::encode(raw.iter().collect::<std::vec::Vec<u8>>());
    let ev=atlas::prove(&pk,&w,parse_field(&context_hex).unwrap(),12,&mut OsRng).unwrap();
    let proof=Proof{a:bytes(&e,&ev.proof.a),b:bytes(&e,&ev.proof.b),c:bytes(&e,&ev.proof.c)};
    let evidence=scalar(&e,&ev.evidence);
    assert_eq!(c.try_certify(&pid,&other,&12,&evidence,&nonce,&proof),Err(Ok(RegistryError::InvalidProof)));
    assert_eq!(c.try_certify(&pid,&subject,&12,&evidence,&wrong,&proof),Err(Ok(RegistryError::InvalidProof)));
    e.mock_auths(&[]);
    assert!(!matches!(c.try_certify(&pid,&subject,&12,&evidence,&nonce,&proof),Ok(Ok(_))));
    e.mock_all_auths();
    let cert=c.certify(&pid,&subject,&12,&evidence,&nonce,&proof);
    assert_eq!(c.try_certify(&pid,&subject,&12,&evidence,&nonce,&proof),Err(Ok(RegistryError::Duplicate)));
    let policy=c.publish_policy(&Policy{profile:pid.clone(),minimum:12,max_age_ledgers:5});
    let stronger=c.publish_policy(&Policy{profile:pid.clone(),minimum:13,max_age_ledgers:5});
    assert!(c.satisfies(&policy,&cert,&subject));
    assert!(!c.satisfies(&stronger,&cert,&subject));
    assert!(!c.satisfies(&policy,&cert,&other));
    e.ledger().set_sequence_number(16);assert!(!c.satisfies(&policy,&cert,&subject));
    e.ledger().set_sequence_number(10);
    c.revoke(&cert);assert!(!c.satisfies(&policy,&cert,&subject));
    assert!(c.certificate(&cert).unwrap().revoked);
    c.disable(&pid);assert!(!c.profile_active(&pid));
    assert_eq!(c.try_certify(&pid,&subject,&12,&evidence,&wrong,&proof),Err(Ok(RegistryError::Disabled)));
    let public=e.crypto().sha256(&Bytes::from_slice(&e,b"Public Global Stellar Network ; September 2015")).to_array();e.ledger().set_network_id(public);
    assert!(!c.satisfies(&policy,&cert,&subject));
}
