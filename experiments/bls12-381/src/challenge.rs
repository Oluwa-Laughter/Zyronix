//! Experimental challenge lifecycle. Sealing hides the benchmark commitment,
//! not the dataset from its curator. Timing does not prove honest labels or no collusion.
use super::{registry, Proof, Relation, modulus};
use soroban_sdk::{contracterror, contractevent, contracttype, symbol_short, xdr::ToXdr,
    Address, BytesN, Env, U256};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChallengeConfig {
    pub curator: Address,
    pub seal: BytesN<32>,
    pub round_salt: BytesN<32>,
    pub commit_end: u32,
    pub reveal_end: u32,
    pub submit_end: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChallengePhase { Committing, Revealed, Finalized, Cancelled, Failed }

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Challenge {
    pub config: ChallengeConfig,
    pub phase: ChallengePhase,
    pub benchmark: Option<U256>,
    pub revealed_at: Option<u32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChallengeSubmission {
    pub profile: BytesN<32>,
    pub certificate: BytesN<32>,
    pub submitted_at: u32,
}

#[contracttype]
enum Store { Round(BytesN<32>), Model(BytesN<32>, Address), Result(BytesN<32>, Address) }

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ChallengeError {
    Missing=101, Duplicate=102, Window=103, Phase=104, Opening=105,
    InvalidConfig=106, ProfileMismatch=107, Certification=108, Network=109,
}

#[contractevent]
pub struct ChallengeCreated { #[topic] pub id: BytesN<32>, pub curator: Address }
#[contractevent]
pub struct ModelCommitted { #[topic] pub round: BytesN<32>, #[topic] pub subject: Address }
#[contractevent]
pub struct ChallengeRevealed { #[topic] pub id: BytesN<32>, pub benchmark: U256 }
#[contractevent]
pub struct ChallengeClosed { #[topic] pub id: BytesN<32>, pub phase: ChallengePhase }
#[contractevent]
pub struct ChallengeCertified { #[topic] pub round: BytesN<32>, #[topic] pub subject: Address, pub certificate: BytesN<32> }

fn network(env: &Env) -> Result<(), ChallengeError> {
    if registry::allowed(env) { Ok(()) } else { Err(ChallengeError::Network) }
}
fn nonzero(v: &BytesN<32>) -> bool { v.to_array().iter().any(|x|*x!=0) }
fn fresh(env: &Env, k: &Store) -> Result<(), ChallengeError> {
    if env.storage().persistent().has(k) { Err(ChallengeError::Duplicate) } else { Ok(()) }
}
pub fn get(env: &Env, id: &BytesN<32>) -> Option<Challenge> { env.storage().persistent().get(&Store::Round(id.clone())) }
fn save(env: &Env, id: &BytesN<32>, round: &Challenge) { env.storage().persistent().set(&Store::Round(id.clone()), round); }
pub fn model(env: &Env, id: &BytesN<32>, subject: &Address) -> Option<U256> {
    env.storage().persistent().get(&Store::Model(id.clone(), subject.clone()))
}
pub fn result(env: &Env, id: &BytesN<32>, subject: &Address) -> Option<ChallengeSubmission> {
    env.storage().persistent().get(&Store::Result(id.clone(), subject.clone()))
}

/// Seal before creating a round. The opening must be independently random and kept private until reveal.
/// Includes round salt, curator, network and contract, preventing reuse as another round's opening.
fn seal(env: &Env, config: &ChallengeConfig, benchmark: &U256, opening: &BytesN<32>) -> BytesN<32> {
    env.crypto().sha256(&(symbol_short!("ZSEALV2"),env.ledger().network_id(),
        env.current_contract_address(),config.curator.clone(),config.round_salt.clone(),
        config.commit_end,config.reveal_end,config.submit_end,benchmark.clone(),opening.clone()).to_xdr(env)).to_bytes()
}
pub fn create(env: &Env, config: ChallengeConfig) -> Result<BytesN<32>, ChallengeError> {
    network(env)?;
    config.curator.require_auth();
    let now=env.ledger().sequence();
    if !nonzero(&config.seal) || !nonzero(&config.round_salt) || now>=config.commit_end ||
        config.commit_end>=config.reveal_end || config.reveal_end>=config.submit_end ||
        config.submit_end-now>env.storage().max_ttl() {
        return Err(ChallengeError::InvalidConfig);
    }
    let id=env.crypto().sha256(&(symbol_short!("ZROUNDV2"),config.clone()).to_xdr(env)).to_bytes();
    let k=Store::Round(id.clone());fresh(env,&k)?;
    save(env,&id,&Challenge{config:config.clone(),phase:ChallengePhase::Committing,benchmark:None,revealed_at:None});
    // Round and child entries stay live at least until submission closes; archival recovery is still needed afterwards.
    env.storage().persistent().extend_ttl(&k,config.submit_end-now,config.submit_end-now);
    ChallengeCreated{id:id.clone(),curator:config.curator}.publish(env);
    Ok(id)
}
pub fn commit(env: &Env, id: BytesN<32>, subject: Address, commitment: U256) -> Result<(), ChallengeError> {
    network(env)?;subject.require_auth();
    let round=get(env,&id).ok_or(ChallengeError::Missing)?;
    if round.phase!=ChallengePhase::Committing { return Err(ChallengeError::Phase); }
    let now=env.ledger().sequence();
    if now>=round.config.commit_end {return Err(ChallengeError::Window);}
    if commitment>=modulus(env) {return Err(ChallengeError::ProfileMismatch);}
    let k=Store::Model(id.clone(),subject.clone());fresh(env,&k)?;
    env.storage().persistent().set(&k,&commitment);
    let life=round.config.submit_end-now;
    env.storage().persistent().extend_ttl(&k,life,life);
    ModelCommitted{round:id,subject}.publish(env);Ok(())
}
pub fn reveal(env: &Env, id: BytesN<32>, benchmark: U256, opening: BytesN<32>) -> Result<(), ChallengeError> {
    network(env)?;
    let mut round=get(env,&id).ok_or(ChallengeError::Missing)?;
    round.config.curator.require_auth();
    if round.phase!=ChallengePhase::Committing {return Err(ChallengeError::Phase);}
    let now=env.ledger().sequence();
    if now<round.config.commit_end || now>=round.config.reveal_end {return Err(ChallengeError::Window);}
    if !nonzero(&opening) || benchmark>=modulus(env) || seal(env,&round.config,&benchmark,&opening)!=round.config.seal {
        return Err(ChallengeError::Opening);
    }
    round.phase=ChallengePhase::Revealed;round.benchmark=Some(benchmark.clone());round.revealed_at=Some(now);
    save(env,&id,&round);ChallengeRevealed{id,benchmark}.publish(env);Ok(())
}
pub fn cancel(env: &Env, id: BytesN<32>) -> Result<(), ChallengeError> {
    network(env)?;
    let mut round=get(env,&id).ok_or(ChallengeError::Missing)?;round.config.curator.require_auth();
    // Cancellation is only allowed before reveal. Issued certificates cannot be silently invalidated by cancellation.
    if round.phase!=ChallengePhase::Committing {return Err(ChallengeError::Phase);}
    if env.ledger().sequence()>=round.config.reveal_end {return Err(ChallengeError::Window);}
    round.phase=ChallengePhase::Cancelled;save(env,&id,&round);
    ChallengeClosed{id,phase:ChallengePhase::Cancelled}.publish(env);Ok(())
}
pub fn finish(env: &Env, id: BytesN<32>) -> Result<ChallengePhase, ChallengeError> {
    network(env)?;
    let mut round=get(env,&id).ok_or(ChallengeError::Missing)?;
    let now=env.ledger().sequence();
    round.phase=match round.phase {
        ChallengePhase::Revealed if now>=round.config.submit_end=>ChallengePhase::Finalized,
        ChallengePhase::Committing if now>=round.config.reveal_end=>ChallengePhase::Failed,
        ChallengePhase::Revealed|ChallengePhase::Committing=>return Err(ChallengeError::Window),
        _=>return Err(ChallengeError::Phase),
    };
    save(env,&id,&round);ChallengeClosed{id,phase:round.phase.clone()}.publish(env);Ok(round.phase)
}
pub fn nonce(env: &Env, id: BytesN<32>, subject: Address) -> BytesN<32> {
    env.crypto().sha256(&(symbol_short!("ZCHALV2"),env.ledger().network_id(),
        env.current_contract_address(),id,subject).to_xdr(env)).to_bytes()
}
pub fn submit(env: &Env, id: BytesN<32>, profile: BytesN<32>, subject: Address, metric: u32, evidence: U256, proof: Proof) -> Result<BytesN<32>, ChallengeError> {
    network(env)?;
    // The registry's certify call requires subject authorization before writing either record.
    // Avoid recording the same require_auth twice in a single root invocation.
    let round=get(env,&id).ok_or(ChallengeError::Missing)?;
    if round.phase!=ChallengePhase::Revealed {return Err(ChallengeError::Phase);}
    let now=env.ledger().sequence();
    if now>=round.config.submit_end {return Err(ChallengeError::Window);}
    let model=model(env,&id,&subject).ok_or(ChallengeError::Missing)?;
    let p=registry::profile(env,&profile).ok_or(ChallengeError::Missing)?;
    if p.relation!=Relation::AtlasThreshold || p.model_owner!=subject || p.benchmark_owner!=round.config.curator ||
        p.model_commitment!=model || round.benchmark!=Some(p.benchmark_commitment) {
        return Err(ChallengeError::ProfileMismatch);
    }
    let k=Store::Result(id.clone(),subject.clone());fresh(env,&k)?;
    let cert=registry::certify(env,profile.clone(),subject.clone(),metric,evidence,nonce(env,id.clone(),subject.clone()),proof)
        .map_err(|_|ChallengeError::Certification)?;
    env.storage().persistent().set(&k,&ChallengeSubmission{profile,certificate:cert.clone(),submitted_at:now});
    let life=round.config.submit_end-now;
    env.storage().persistent().extend_ttl(&k,life,life);
    ChallengeCertified{round:id,subject,certificate:cert.clone()}.publish(env);Ok(cert)
}
