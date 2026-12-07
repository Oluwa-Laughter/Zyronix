#![no_std]

use soroban_sdk::{
    contract, contractevent, contractimpl, contracttype, xdr::ToXdr, Address, BytesN, Env, U256,
};

pub use governance::{AdminAccepted, AdminCancelled, AdminNominated, PolicyVersionPublished};
pub use zyronix_sdk::{
    AdminNomination, Artifact, Certificate, Error, Policy, Profile, Proof, VerifyingKey,
};

mod governance;
mod network;
mod verifier;

const BENCHMARK_SIZE: u32 = 4;

#[contractevent]
pub struct Certified {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub subject: Address,
    pub profile: BytesN<32>,
    pub score: u32,
}

#[contractevent]
pub struct Revoked {
    #[topic]
    pub id: BytesN<32>,
}

#[contracttype]
struct StoredProfile {
    profile: Profile,
    active: bool,
}

#[contracttype]
enum Key {
    Admin,
    Model(BytesN<32>),
    Benchmark(BytesN<32>),
    Profile(BytesN<32>),
    Policy(BytesN<32>),
    Certificate(BytesN<32>),
}

#[contract]
pub struct Zyronix;

#[contractimpl]
impl Zyronix {
    pub fn __constructor(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&Key::Admin, &admin);
    }

    pub fn admin(env: Env) -> Address {
        governance::admin(&env)
    }

    pub fn pending_admin(env: Env) -> Option<AdminNomination> {
        governance::pending_admin(&env)
    }

    /// Replace the pending nomination. The current administrator remains in office.
    pub fn nominate_admin(env: Env, successor: Address, expires_at: u32) -> Result<u32, Error> {
        governance::nominate(&env, successor, expires_at)
    }

    /// Install the successor after it authorizes acceptance of this exact nomination.
    pub fn accept_admin(env: Env, id: u32) -> Result<(), Error> {
        governance::accept(&env, id)
    }

    pub fn cancel_admin(env: Env, id: u32) -> Result<(), Error> {
        governance::cancel(&env, id)
    }

    pub fn register_model(env: Env, artifact: Artifact) -> Result<BytesN<32>, Error> {
        let id = artifact_id(&env, soroban_sdk::symbol_short!("model"), &artifact);
        register_artifact(&env, Key::Model(id.clone()), artifact)?;
        Ok(id)
    }

    pub fn register_benchmark(env: Env, artifact: Artifact) -> Result<BytesN<32>, Error> {
        let id = artifact_id(&env, soroban_sdk::symbol_short!("benchmark"), &artifact);
        register_artifact(&env, Key::Benchmark(id.clone()), artifact)?;
        Ok(id)
    }

    pub fn model(env: Env, id: BytesN<32>) -> Option<Artifact> {
        env.storage().persistent().get(&Key::Model(id))
    }

    pub fn benchmark(env: Env, id: BytesN<32>) -> Option<Artifact> {
        env.storage().persistent().get(&Key::Benchmark(id))
    }

    pub fn register_profile(env: Env, id: BytesN<32>, profile: Profile) -> Result<(), Error> {
        network::require_demo_network(&env)?;
        require_admin(&env);
        let key = Key::Profile(id);
        ensure_new(&env, &key)?;
        Self::model(env.clone(), profile.model.clone())
            .ok_or(Error::Missing)?
            .owner
            .require_auth();
        Self::benchmark(env.clone(), profile.benchmark.clone())
            .ok_or(Error::Missing)?
            .owner
            .require_auth();
        verifier::validate_key(&env, &profile.key)?;
        env.storage().persistent().set(
            &key,
            &StoredProfile {
                profile,
                active: true,
            },
        );
        Ok(())
    }

    pub fn profile(env: Env, id: BytesN<32>) -> Option<Profile> {
        stored_profile(&env, id).map(|entry| entry.profile)
    }

    pub fn profile_active(env: Env, id: BytesN<32>) -> bool {
        stored_profile(&env, id).is_some_and(|entry| entry.active)
    }

    pub fn disable_profile(env: Env, id: BytesN<32>) -> Result<(), Error> {
        require_admin(&env);
        let mut entry = stored_profile(&env, id.clone()).ok_or(Error::Missing)?;
        entry.active = false;
        env.storage().persistent().set(&Key::Profile(id), &entry);
        Ok(())
    }

    pub fn set_policy(env: Env, id: BytesN<32>, policy: Policy) -> Result<(), Error> {
        require_admin(&env);
        if policy.min_score > BENCHMARK_SIZE || policy.max_age_ledgers == 0 {
            return Err(Error::InvalidPolicy);
        }
        if Self::profile(env.clone(), policy.profile.clone()).is_none() {
            return Err(Error::Missing);
        }
        governance::set_policy(&env, id, policy)
    }

    pub fn policy(env: Env, id: BytesN<32>) -> Option<Policy> {
        env.storage().persistent().get(&Key::Policy(id))
    }

    /// Return the latest recorded version. A legacy policy can lack a version.
    pub fn policy_head(env: Env, id: BytesN<32>) -> Option<u32> {
        governance::head(&env, &id)
    }

    pub fn policy_version(env: Env, id: BytesN<32>, version: u32) -> Option<Policy> {
        governance::version(&env, id, version)
    }

    pub fn context(env: Env, profile: BytesN<32>, subject: Address, nonce: BytesN<32>) -> U256 {
        let preimage = (
            soroban_sdk::symbol_short!("ZYRONIX1"),
            env.ledger().network_id(),
            env.current_contract_address(),
            profile,
            subject,
            nonce,
        )
            .to_xdr(&env);
        let mut digest = env.crypto().sha256(&preimage).to_array();
        // A 248-bit value is always canonical in BN254 Fr.
        digest[0] = 0;
        U256::from_be_bytes(&env, &BytesN::from_array(&env, &digest).into())
    }

    pub fn certify(
        env: Env,
        profile_id: BytesN<32>,
        subject: Address,
        score: u32,
        evidence: U256,
        nonce: BytesN<32>,
        proof: Proof,
    ) -> Result<BytesN<32>, Error> {
        network::require_demo_network(&env)?;
        subject.require_auth();
        if score > BENCHMARK_SIZE {
            return Err(Error::InvalidScore);
        }
        let entry = stored_profile(&env, profile_id.clone()).ok_or(Error::Missing)?;
        if !entry.active {
            return Err(Error::DisabledProfile);
        }
        let profile = entry.profile;
        let id = env
            .crypto()
            .sha256(&(profile_id.clone(), subject.clone(), nonce.clone()).to_xdr(&env))
            .to_bytes();
        let key = Key::Certificate(id.clone());
        ensure_new(&env, &key)?;

        let model = Self::model(env.clone(), profile.model).ok_or(Error::Missing)?;
        let benchmark = Self::benchmark(env.clone(), profile.benchmark).ok_or(Error::Missing)?;
        let inputs = [
            model.commitment,
            benchmark.commitment,
            Self::context(
                env.clone(),
                profile_id.clone(),
                subject.clone(),
                nonce.clone(),
            ),
            U256::from_u32(&env, score),
            evidence.clone(),
        ];
        if !verifier::verify(&env, &profile.key, &proof, &inputs)? {
            return Err(Error::InvalidProof);
        }

        let certificate = Certificate {
            profile: profile_id.clone(),
            subject: subject.clone(),
            score,
            evidence,
            nonce,
            issued_at: env.ledger().sequence(),
            revoked: false,
        };
        env.storage().persistent().set(&key, &certificate);
        Certified {
            id: id.clone(),
            subject,
            profile: profile_id,
            score,
        }
        .publish(&env);
        Ok(id)
    }

    pub fn certificate(env: Env, id: BytesN<32>) -> Option<Certificate> {
        env.storage().persistent().get(&Key::Certificate(id))
    }

    pub fn revoke(env: Env, id: BytesN<32>) -> Result<(), Error> {
        require_admin(&env);
        let mut certificate = Self::certificate(env.clone(), id.clone()).ok_or(Error::Missing)?;
        if !certificate.revoked {
            certificate.revoked = true;
            env.storage()
                .persistent()
                .set(&Key::Certificate(id.clone()), &certificate);
            Revoked { id }.publish(&env);
        }
        Ok(())
    }

    /// Evaluate the current rules for this exact subject, including contract addresses.
    pub fn satisfies(env: Env, policy_id: BytesN<32>, id: BytesN<32>, subject: Address) -> bool {
        if network::require_demo_network(&env).is_err() {
            return false;
        }
        let policy = Self::policy(env.clone(), policy_id);
        satisfies_policy(&env, policy, id, subject)
    }

    /// Evaluate an immutable rule version against current certificate and profile state.
    pub fn satisfies_version(
        env: Env,
        policy_id: BytesN<32>,
        version: u32,
        id: BytesN<32>,
        subject: Address,
    ) -> bool {
        if network::require_demo_network(&env).is_err() {
            return false;
        }
        let policy = governance::version(&env, policy_id, version);
        satisfies_policy(&env, policy, id, subject)
    }
}

fn satisfies_policy(env: &Env, policy: Option<Policy>, id: BytesN<32>, subject: Address) -> bool {
    let (Some(policy), Some(cert)) = (policy, Zyronix::certificate(env.clone(), id)) else {
        return false;
    };
    policy.active
        && !cert.revoked
        && cert.subject == subject
        && cert.profile == policy.profile
        && Zyronix::profile_active(env.clone(), cert.profile)
        && cert.score >= policy.min_score
        && env
            .ledger()
            .sequence()
            .checked_sub(cert.issued_at)
            .is_some_and(|age| age <= policy.max_age_ledgers)
}

fn stored_profile(env: &Env, id: BytesN<32>) -> Option<StoredProfile> {
    env.storage().persistent().get(&Key::Profile(id))
}

fn artifact_id(env: &Env, kind: soroban_sdk::Symbol, artifact: &Artifact) -> BytesN<32> {
    env.crypto()
        .sha256(&(kind, artifact.owner.clone(), artifact.commitment.clone()).to_xdr(env))
        .to_bytes()
}

fn register_artifact(env: &Env, key: Key, artifact: Artifact) -> Result<(), Error> {
    artifact.owner.require_auth();
    ensure_new(env, &key)?;
    verifier::check_field(env, &artifact.commitment)?;
    env.storage().persistent().set(&key, &artifact);
    Ok(())
}

fn ensure_new(env: &Env, key: &Key) -> Result<(), Error> {
    if env.storage().persistent().has(key) {
        return Err(Error::Duplicate);
    }
    Ok(())
}

fn require_admin(env: &Env) {
    governance::admin(env).require_auth();
}

#[cfg(test)]
mod tests;
