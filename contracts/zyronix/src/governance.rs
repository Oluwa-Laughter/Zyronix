use soroban_sdk::{contractevent, contracttype, Address, BytesN, Env};

use crate::{AdminNomination, Error, Key, Policy};

#[contracttype]
enum GovernanceKey {
    AdminSequence,
    PendingAdmin,
    PolicyHead(BytesN<32>),
    PolicyVersion(BytesN<32>, u32),
}

#[contractevent]
pub struct AdminNominated {
    #[topic]
    pub id: u32,
    pub successor: Address,
    pub expires_at: u32,
}

#[contractevent]
pub struct AdminAccepted {
    #[topic]
    pub id: u32,
    pub previous: Address,
    pub admin: Address,
}

#[contractevent]
pub struct AdminCancelled {
    #[topic]
    pub id: u32,
}

#[contractevent]
pub struct PolicyVersionPublished {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub version: u32,
}

pub(super) fn admin(env: &Env) -> Address {
    env.storage().instance().get(&Key::Admin).unwrap()
}

pub(super) fn pending_admin(env: &Env) -> Option<AdminNomination> {
    env.storage().instance().get(&GovernanceKey::PendingAdmin)
}

pub(super) fn nominate(env: &Env, successor: Address, expires_at: u32) -> Result<u32, Error> {
    let current = admin(env);
    current.require_auth();
    if successor == current
        || successor == env.current_contract_address()
        || expires_at <= env.ledger().sequence()
    {
        return Err(Error::InvalidNomination);
    }

    let instance = env.storage().instance();
    let previous_id: u32 = instance.get(&GovernanceKey::AdminSequence).unwrap_or(0);
    let id = previous_id
        .checked_add(1)
        .ok_or(Error::GovernanceOverflow)?;
    instance.set(&GovernanceKey::AdminSequence, &id);
    instance.set(
        &GovernanceKey::PendingAdmin,
        &AdminNomination {
            id,
            successor: successor.clone(),
            expires_at,
        },
    );
    AdminNominated {
        id,
        successor,
        expires_at,
    }
    .publish(env);
    Ok(id)
}

pub(super) fn accept(env: &Env, id: u32) -> Result<(), Error> {
    let nomination = pending_admin(env)
        .filter(|nomination| nomination.id == id)
        .ok_or(Error::StaleNomination)?;
    if env.ledger().sequence() >= nomination.expires_at {
        return Err(Error::InvalidNomination);
    }
    nomination.successor.require_auth();
    let previous = admin(env);
    let instance = env.storage().instance();
    instance.set(&Key::Admin, &nomination.successor);
    instance.remove(&GovernanceKey::PendingAdmin);
    AdminAccepted {
        id,
        previous,
        admin: nomination.successor,
    }
    .publish(env);
    Ok(())
}

pub(super) fn cancel(env: &Env, id: u32) -> Result<(), Error> {
    admin(env).require_auth();
    if !pending_admin(env).is_some_and(|nomination| nomination.id == id) {
        return Err(Error::StaleNomination);
    }
    env.storage()
        .instance()
        .remove(&GovernanceKey::PendingAdmin);
    AdminCancelled { id }.publish(env);
    Ok(())
}

pub(super) fn head(env: &Env, id: &BytesN<32>) -> Option<u32> {
    env.storage()
        .persistent()
        .get(&GovernanceKey::PolicyHead(id.clone()))
}

pub(super) fn version(env: &Env, id: BytesN<32>, version: u32) -> Option<Policy> {
    env.storage()
        .persistent()
        .get(&GovernanceKey::PolicyVersion(id, version))
}

pub(super) fn set_policy(env: &Env, id: BytesN<32>, policy: Policy) -> Result<(), Error> {
    let key = Key::Policy(id.clone());
    let storage = env.storage().persistent();
    let mut head = head(env, &id).unwrap_or(0);
    if let Some(previous) = storage.get::<_, Policy>(&key) {
        if head == 0 {
            // The legacy deployment stored the mutable rules under the same key.
            // Capture those rules before any update can replace them.
            publish_version(env, &id, 1, &previous)?;
            head = 1;
        }
        if previous == policy {
            return Ok(());
        }
    }

    let next = head.checked_add(1).ok_or(Error::GovernanceOverflow)?;
    publish_version(env, &id, next, &policy)?;
    storage.set(&key, &policy);
    Ok(())
}

fn publish_version(env: &Env, id: &BytesN<32>, version: u32, policy: &Policy) -> Result<(), Error> {
    let key = GovernanceKey::PolicyVersion(id.clone(), version);
    let storage = env.storage().persistent();
    if storage.has(&key) {
        return Err(Error::Duplicate);
    }
    storage.set(&key, policy);
    storage.set(&GovernanceKey::PolicyHead(id.clone()), &version);
    PolicyVersionPublished {
        id: id.clone(),
        version,
    }
    .publish(env);
    Ok(())
}

#[cfg(test)]
mod tests;
