#![no_std]
//! Example downstream application: records a review submission only if an immutable
//! external certificate policy authorizes the subject. This does not attest live inference.
use soroban_sdk::{contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    Address, Bytes, BytesN, Env};

#[contractclient(name = "PolicyClient")]
pub trait PolicyOracle {
    fn satisfies(env: Env, policy: BytesN<32>, cert: BytesN<32>, subject: Address) -> bool;
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding { pub issuer: Address, pub policy: BytesN<32> }

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Submission { pub certificate: BytesN<32>, pub accepted_at: u32 }

#[contracttype]
enum Key { Binding, Action(Address, BytesN<32>) }

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum GateError { Network=1, Denied=2, Duplicate=3, InvalidAction=4 }

#[contractevent]
pub struct ReviewAccepted {
    #[topic] pub subject: Address,
    #[topic] pub action: BytesN<32>,
    pub certificate: BytesN<32>,
}

#[contract]
pub struct CapabilityGate;

fn testnet(e:&Env)->bool {
    e.ledger().network_id()==e.crypto().sha256(&Bytes::from_slice(e,b"Test SDF Network ; September 2015")).to_bytes()
}

#[contractimpl]
impl CapabilityGate {
    /// The consumer chooses the trusted issuer and policy at deployment; no mutable pointer.
    pub fn __constructor(e:Env, issuer:Address, policy:BytesN<32>) {
        e.storage().instance().set(&Key::Binding,&Binding{issuer,policy});
    }
    pub fn binding(e:Env)->Binding {e.storage().instance().get(&Key::Binding).unwrap()}
    pub fn authorized(e:Env,subject:Address,certificate:BytesN<32>)->bool {
        if !testnet(&e){return false;}
        let binding=Self::binding(e.clone());
        matches!(PolicyClient::new(&e,&binding.issuer).try_satisfies(&binding.policy,&certificate,&subject),Ok(Ok(true)))
    }
    pub fn submit(e:Env,subject:Address,certificate:BytesN<32>,action:BytesN<32>)->Result<(),GateError>{
        if !testnet(&e){return Err(GateError::Network);}
        subject.require_auth();
        if action.to_array().iter().all(|b|*b==0){return Err(GateError::InvalidAction);}
        if !Self::authorized(e.clone(),subject.clone(),certificate.clone()){return Err(GateError::Denied);}
        let k=Key::Action(subject.clone(),action.clone());
        if e.storage().persistent().has(&k){return Err(GateError::Duplicate);}
        e.storage().persistent().set(&k,&Submission{certificate:certificate.clone(),accepted_at:e.ledger().sequence()});
        ReviewAccepted{subject,action,certificate}.publish(&e);
        Ok(())
    }
    /// Historical receipt, not a continuing grant of authority.
    pub fn receipt(e:Env,subject:Address,action:BytesN<32>)->Option<Submission>{
        e.storage().persistent().get(&Key::Action(subject,action))
    }
}
