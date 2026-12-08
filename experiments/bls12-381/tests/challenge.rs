use rand::rngs::OsRng;
use soroban_sdk::{symbol_short,xdr::ToXdr,testutils::{Address as _,EnvTestConfig,Ledger},Address,Bytes,BytesN,Env,Vec,U256};
use zyronix_bls_experiment::{Admission,BlsVerifier,BlsVerifierClient,ChallengeConfig,ChallengeError,ChallengePhase,Key,Proof,Relation};
use zyronix_bls_prover::{atlas::{self,AtlasWitness,ATLAS_ROWS},parse_field,Row,verifying_key};

fn bytes<const N:usize>(e:&Env,s:&str)->BytesN<N>{BytesN::from_array(e,&hex::decode(s).unwrap().try_into().unwrap())}
fn scalar(e:&Env,s:&str)->U256{U256::from_be_bytes(e,&Bytes::from_slice(e,&hex::decode(s).unwrap()))}
fn seal(e:&Env,contract:&Address,c:&ChallengeConfig,b:&U256,o:&BytesN<32>)->BytesN<32>{
    e.crypto().sha256(&(symbol_short!("ZSEALV2"),e.ledger().network_id(),contract.clone(),c.curator.clone(),c.round_salt.clone(),
        c.commit_end,c.reveal_end,c.submit_end,b.clone(),o.clone()).to_xdr(e)).to_bytes()
}
#[test]
fn challenge_binds_real_threshold_proof_and_rejects_replay(){
    let mut e=Env::default();e.set_config(EnvTestConfig{capture_snapshot_at_drop:false});
    e.ledger().set_protocol_version(25);
    e.ledger().set_network_id(e.crypto().sha256(&Bytes::from_slice(&e,b"Test SDF Network ; September 2015")).to_array());
    e.ledger().set_sequence_number(10);
    e.cost_estimate().budget().reset_unlimited();e.mock_all_auths();
    let admin=Address::generate(&e);let subject=Address::generate(&e);let curator=Address::generate(&e);
    let id=e.register(BlsVerifier,(&admin,));let c=BlsVerifierClient::new(&e,&id);
    let mut rows=[Row{features:[0,0],label:false};ATLAS_ROWS];rows[0].label=true;
    let w=AtlasWitness{weights:[0,0],bias:0,threshold:1,rows,model_salt:format!("{:064x}",17),benchmark_salt:format!("{:064x}",19)};
    let pk=atlas::setup(&mut OsRng).unwrap();let vk=verifying_key(&pk);let commitments=atlas::commitments(&w).unwrap();
    let model=scalar(&e,&commitments.model_commitment);let benchmark=scalar(&e,&commitments.benchmark_commitment);
    let opening=BytesN::from_array(&e,&[9;32]);
    let mut cfg=ChallengeConfig{curator:curator.clone(),seal:BytesN::from_array(&e,&[0;32]),round_salt:BytesN::from_array(&e,&[1;32]),commit_end:20,reveal_end:30,submit_end:40};
    cfg.seal=seal(&e,&id,&cfg,&benchmark,&opening);
    e.mock_auths(&[]);
    assert!(!matches!(c.try_challenge_create(&cfg),Ok(Ok(_))));
    e.mock_all_auths();
    let round=c.challenge_create(&cfg);assert_eq!(c.try_challenge_create(&cfg),Err(Ok(ChallengeError::Duplicate)));
    let mut cfg2=cfg.clone();cfg2.round_salt=BytesN::from_array(&e,&[2;32]);cfg2.seal=seal(&e,&id,&cfg2,&benchmark,&opening);
    let other=c.challenge_create(&cfg2);
    let mut cfg3=cfg.clone();cfg3.round_salt=BytesN::from_array(&e,&[3;32]);cfg3.seal=seal(&e,&id,&cfg3,&benchmark,&opening);
    let cancelled=c.challenge_create(&cfg3);
    e.mock_auths(&[]);assert!(!matches!(c.try_challenge_cancel(&cancelled),Ok(Ok(_))));
    e.mock_all_auths();c.challenge_cancel(&cancelled);
    assert_eq!(c.try_challenge_commit(&cancelled,&subject,&model),Err(Ok(ChallengeError::Phase)));
    let mut cfg4=cfg.clone();cfg4.round_salt=BytesN::from_array(&e,&[4;32]);cfg4.seal=seal(&e,&id,&cfg4,&benchmark,&opening);
    let missed=c.challenge_create(&cfg4);
    assert_eq!(c.try_challenge_reveal(&round,&benchmark,&opening),Err(Ok(ChallengeError::Window)));
    e.mock_auths(&[]);assert!(!matches!(c.try_challenge_commit(&round,&subject,&model),Ok(Ok(_))));
    e.mock_all_auths();c.challenge_commit(&round,&subject,&model);c.challenge_commit(&other,&subject,&model);
    assert_eq!(c.try_challenge_commit(&round,&subject,&model),Err(Ok(ChallengeError::Duplicate)));
    assert_eq!(c.try_challenge_finish(&round),Err(Ok(ChallengeError::Window)));
    e.ledger().set_sequence_number(20);
    assert_eq!(c.try_challenge_commit(&round,&Address::generate(&e),&model),Err(Ok(ChallengeError::Window)));
    assert_eq!(c.try_challenge_reveal(&round,&benchmark,&BytesN::from_array(&e,&[8;32])),Err(Ok(ChallengeError::Opening)));
    e.mock_auths(&[]);assert!(!matches!(c.try_challenge_reveal(&round,&benchmark,&opening),Ok(Ok(_))));
    e.mock_all_auths();c.challenge_reveal(&round,&benchmark,&opening);c.challenge_reveal(&other,&benchmark,&opening);
    assert_eq!(c.try_challenge_cancel(&round),Err(Ok(ChallengeError::Phase)));
    let key=Key{alpha:bytes(&e,&vk.alpha),beta:bytes(&e,&vk.beta),gamma:bytes(&e,&vk.gamma),delta:bytes(&e,&vk.delta),ic:Vec::from_iter(&e,vk.ic.iter().map(|p|bytes(&e,p)))};
    let admission=Admission{relation:Relation::AtlasThreshold,model_owner:subject.clone(),benchmark_owner:curator,model_commitment:model.clone(),benchmark_commitment:benchmark.clone(),
        circuit_digest:BytesN::from_array(&e,&[1;32]),setup_digest:BytesN::from_array(&e,&[2;32]),key};
    let pid=c.admit(&admission);
    let nonce=c.challenge_nonce(&round,&subject);let context=c.context(&pid,&subject,&nonce);
    let context_hex=hex::encode(context.to_be_bytes().iter().collect::<std::vec::Vec<u8>>());
    let ev=atlas::prove(&pk,&w,parse_field(&context_hex).unwrap(),12,&mut OsRng).unwrap();
    let proof=Proof{a:bytes(&e,&ev.proof.a),b:bytes(&e,&ev.proof.b),c:bytes(&e,&ev.proof.c)};let evidence=scalar(&e,&ev.evidence);
    let mut mismatch=admission.clone();mismatch.model_commitment=U256::from_u32(&e,1);let wrong=c.admit(&mismatch);
    assert_eq!(c.try_challenge_submit(&round,&wrong,&subject,&12,&evidence,&proof),Err(Ok(ChallengeError::ProfileMismatch)));
    assert!(!matches!(c.try_challenge_submit(&other,&pid,&subject,&12,&evidence,&proof),Ok(Ok(_))));
    assert!(c.challenge_result(&other,&subject).is_none());
    e.mock_auths(&[]);assert!(!matches!(c.try_challenge_submit(&round,&pid,&subject,&12,&evidence,&proof),Ok(Ok(_))));
    e.mock_all_auths();let cert=c.challenge_submit(&round,&pid,&subject,&12,&evidence,&proof);
    assert_eq!(c.challenge_result(&round,&subject).unwrap().certificate,cert);
    assert_eq!(c.certificate(&cert).unwrap().nonce,nonce);
    assert_eq!(c.try_challenge_submit(&round,&pid,&subject,&12,&evidence,&proof),Err(Ok(ChallengeError::Duplicate)));
    e.ledger().set_sequence_number(30);
    assert_eq!(c.challenge_finish(&missed),ChallengePhase::Failed);
    assert_eq!(c.try_challenge_reveal(&missed,&benchmark,&opening),Err(Ok(ChallengeError::Phase)));
    e.ledger().set_sequence_number(40);
    assert_eq!(c.try_challenge_submit(&other,&pid,&subject,&12,&evidence,&proof),Err(Ok(ChallengeError::Window)));
    assert_eq!(c.challenge_finish(&round),ChallengePhase::Finalized);
    assert_eq!(c.try_challenge_submit(&round,&pid,&subject,&12,&evidence,&proof),Err(Ok(ChallengeError::Phase)));
    e.ledger().set_network_id([0x33;32]);
    assert_eq!(c.try_challenge_create(&cfg),Err(Ok(ChallengeError::Network)));
}
