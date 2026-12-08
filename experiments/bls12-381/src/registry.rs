//! Testnet/local-only certificate registry for experimental BLS proofs.
//! An admitted key is a governed choice, not a cryptographic proof of setup provenance.
use super::{BlsVerifier, Key, Proof, canonical, modulus};
use soroban_sdk::{contracterror, contractevent, contracttype, symbol_short, xdr::ToXdr,
    crypto::bls12_381::{G1Affine,G2Affine}, Address, Bytes, BytesN, Env, U256, Vec};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Relation { ReferenceExact, AtlasThreshold }

impl Relation {
    fn bounds(&self) -> (u32,u32) {
        match self { Self::ReferenceExact => (0,4), Self::AtlasThreshold => (1,16) }
    }
}

#[contracttype]
#[derive(Clone)]
pub struct Admission {
    pub relation: Relation,
    pub model_owner: Address,
    pub benchmark_owner: Address,
    pub model_commitment: U256,
    pub benchmark_commitment: U256,
    pub circuit_digest: BytesN<32>,
    pub setup_digest: BytesN<32>,
    pub key: Key,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Certificate {
    pub profile: BytesN<32>,
    pub subject: Address,
    pub relation: Relation,
    pub metric: u32,
    pub evidence: U256,
    pub nonce: BytesN<32>,
    pub issued_at: u32,
    pub revoked: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub profile: BytesN<32>,
    pub minimum: u32,
    pub max_age_ledgers: u32,
}

#[contracttype]
#[derive(Clone)]
struct StoredProfile { admission: Admission, active: bool }

#[contracttype]
enum Storage {
    Admin,
    Profile(BytesN<32>),
    Certificate(BytesN<32>),
    Policy(BytesN<32>),
}

#[contracterror]
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
#[repr(u32)]
pub enum RegistryError { Missing=1, Duplicate=2, InvalidProfile=3, InvalidMetric=4, InvalidProof=5, Disabled=6, InvalidPolicy=7, Network=8 }

#[contractevent]
pub struct ProfileAdmitted { #[topic] pub id: BytesN<32>, pub relation: Relation }
#[contractevent]
pub struct ProfileDisabled { #[topic] pub id: BytesN<32> }
#[contractevent]
pub struct CertifiedV2 { #[topic] pub id: BytesN<32>, #[topic] pub subject: Address, pub profile: BytesN<32>, pub relation: Relation, pub metric: u32 }
#[contractevent]
pub struct RevokedV2 { #[topic] pub id: BytesN<32> }
#[contractevent]
pub struct PolicyPublished { #[topic] pub id: BytesN<32>, pub profile: BytesN<32> }

pub(crate) fn allowed(env:&Env)->bool {
    // Exact Testnet identity; local host tests emulate the Testnet passphrase.
    let testnet=Bytes::from_slice(env,b"Test SDF Network ; September 2015");
    env.ledger().network_id()==env.crypto().sha256(&testnet).to_bytes()
}
fn require_network(env:&Env)->Result<(),RegistryError> {
    if allowed(env) { Ok(()) } else { Err(RegistryError::Network) }
}
pub fn initialize(env:&Env,admin:Address) {
    admin.require_auth();
    env.storage().instance().set(&Storage::Admin,&admin);
}
fn admin(env:&Env)->Result<(),RegistryError> {
    let a:Address=env.storage().instance().get(&Storage::Admin).ok_or(RegistryError::Missing)?;
    a.require_auth(); Ok(())
}
fn nonzero(value:&BytesN<32>)->bool { value.to_array().iter().any(|x|*x!=0) }
fn fresh(env:&Env,k:&Storage)->Result<(),RegistryError> {
    if env.storage().persistent().has(k) { Err(RegistryError::Duplicate) } else { Ok(()) }
}
fn stored(env:&Env,id:&BytesN<32>)->Option<StoredProfile> { env.storage().persistent().get(&Storage::Profile(id.clone())) }
pub fn profile(env:&Env,id:&BytesN<32>)->Option<Admission> { stored(env,id).map(|p|p.admission) }
pub fn active(env:&Env,id:&BytesN<32>)->bool { allowed(env) && stored(env,id).is_some_and(|p|p.active) }
pub fn admit(env:&Env,p:Admission)->Result<BytesN<32>,RegistryError> {
    require_network(env)?;
    admin(env)?;
    p.model_owner.require_auth();
    p.benchmark_owner.require_auth();
    let r=modulus(env);
    if p.model_commitment>=r || p.benchmark_commitment>=r || !nonzero(&p.circuit_digest) ||
        !nonzero(&p.setup_digest) || p.key.ic.len()!=6 { return Err(RegistryError::InvalidProfile); }
    let bls=env.crypto().bls12_381();
    let valid_g1=|v:&BytesN<96>| canonical(v) && bls.g1_is_in_subgroup(&G1Affine::from_bytes(v.clone()));
    let valid_g2=|v:&BytesN<192>| canonical(v) && bls.g2_is_in_subgroup(&G2Affine::from_bytes(v.clone()));
    if !valid_g1(&p.key.alpha) || p.key.ic.iter().any(|v|!valid_g1(&v)) ||
        !valid_g2(&p.key.beta) || !valid_g2(&p.key.gamma) || !valid_g2(&p.key.delta) {
        return Err(RegistryError::InvalidProfile);
    }
    let id=env.crypto().sha256(&(symbol_short!("ZPROFV2"),p.clone()).to_xdr(env)).to_bytes();
    let k=Storage::Profile(id.clone());fresh(env,&k)?;
    env.storage().persistent().set(&k,&StoredProfile{admission:p.clone(),active:true});
    ProfileAdmitted{id:id.clone(),relation:p.relation}.publish(env);
    Ok(id)
}
pub fn disable(env:&Env,id:BytesN<32>)->Result<(),RegistryError>{
    require_network(env)?;admin(env)?;
    let mut p=stored(env,&id).ok_or(RegistryError::Missing)?;
    if p.active {p.active=false;env.storage().persistent().set(&Storage::Profile(id.clone()),&p);ProfileDisabled{id}.publish(env);}
    Ok(())
}
pub fn context(env:&Env,id:BytesN<32>,subject:Address,nonce:BytesN<32>)->U256{
    let mut digest=env.crypto().sha256(&(symbol_short!("ZYRONIX2"),env.ledger().network_id(),
        env.current_contract_address(),id,subject,nonce).to_xdr(env)).to_array();
    digest[0]=0; U256::from_be_bytes(env,&BytesN::from_array(env,&digest).into())
}
pub fn certify(env:&Env,id:BytesN<32>,subject:Address,metric:u32,evidence:U256,nonce:BytesN<32>,proof:Proof)->Result<BytesN<32>,RegistryError>{
    require_network(env)?;subject.require_auth();
    let p=profile(env,&id).ok_or(RegistryError::Missing)?;
    if !active(env,&id){return Err(RegistryError::Disabled);}
    let (lo,hi)=p.relation.bounds();
    if metric<lo || metric>hi {return Err(RegistryError::InvalidMetric);}
    let cert_id=env.crypto().sha256(&(symbol_short!("ZCERTV2"),id.clone(),subject.clone(),nonce.clone()).to_xdr(env)).to_bytes();
    let key=Storage::Certificate(cert_id.clone());fresh(env,&key)?;
    let inputs=Vec::from_array(env,[p.model_commitment,p.benchmark_commitment,context(env,id.clone(),subject.clone(),nonce.clone()),U256::from_u32(env,metric),evidence.clone()]);
    let valid=match p.relation { Relation::ReferenceExact=>BlsVerifier::verify_ref(env.clone(),p.key,proof,inputs),
        Relation::AtlasThreshold=>BlsVerifier::verify_atlas(env.clone(),p.key,proof,inputs) };
    if !valid {return Err(RegistryError::InvalidProof);}
    let cert=Certificate{profile:id.clone(),subject:subject.clone(),relation:p.relation.clone(),metric,evidence,nonce,issued_at:env.ledger().sequence(),revoked:false};
    env.storage().persistent().set(&key,&cert);
    CertifiedV2{id:cert_id.clone(),subject,profile:id,relation:p.relation,metric}.publish(env);
    Ok(cert_id)
}
pub fn certificate(env:&Env,id:&BytesN<32>)->Option<Certificate>{env.storage().persistent().get(&Storage::Certificate(id.clone()))}
pub fn revoke(env:&Env,id:BytesN<32>)->Result<(),RegistryError>{
    require_network(env)?;admin(env)?;
    let mut cert=certificate(env,&id).ok_or(RegistryError::Missing)?;
    if !cert.revoked {cert.revoked=true;env.storage().persistent().set(&Storage::Certificate(id.clone()),&cert);RevokedV2{id}.publish(env);}
    Ok(())
}
pub fn publish_policy(env:&Env,p:Policy)->Result<BytesN<32>,RegistryError>{
    require_network(env)?;admin(env)?;
    let profile=profile(env,&p.profile).ok_or(RegistryError::Missing)?;
    let (lo,hi)=profile.relation.bounds();
    if p.minimum<lo || p.minimum>hi || p.max_age_ledgers==0 {return Err(RegistryError::InvalidPolicy);}
    let id=env.crypto().sha256(&(symbol_short!("ZPOLV2"),p.clone()).to_xdr(env)).to_bytes();
    let key=Storage::Policy(id.clone());fresh(env,&key)?;
    env.storage().persistent().set(&key,&p);
    PolicyPublished{id:id.clone(),profile:p.profile}.publish(env);Ok(id)
}
pub fn policy(env:&Env,id:&BytesN<32>)->Option<Policy>{env.storage().persistent().get(&Storage::Policy(id.clone()))}
pub fn satisfies(env:&Env,pid:BytesN<32>,cid:BytesN<32>,subject:Address)->bool{
    if !allowed(env){return false;}
    let (Some(p),Some(c))=(policy(env,&pid),certificate(env,&cid)) else {return false;};
    if c.revoked || c.subject!=subject || c.profile!=p.profile || c.metric<p.minimum || !active(env,&c.profile){return false;}
    let Some(profile)=profile(env,&c.profile) else{return false;};
    c.relation==profile.relation && env.ledger().sequence().checked_sub(c.issued_at).is_some_and(|age|age<=p.max_age_ledgers)
}
