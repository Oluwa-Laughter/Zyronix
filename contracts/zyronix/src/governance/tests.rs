use soroban_sdk::{
    contracttype,
    testutils::{Address as _, EnvTestConfig, Ledger as _, MockAuth, MockAuthInvoke},
    vec, Address, BytesN, Env, IntoVal, Val, Vec, U256,
};

use super::GovernanceKey;
use crate::{Certificate, Error, Policy, Profile, VerifyingKey, Zyronix, ZyronixClient};

fn register() -> (Env, Address, Address) {
    let mut env = Env::default();
    env.set_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.ledger().set_sequence_number(100);
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let address = env.register(Zyronix, (&admin,));
    env.mock_auths(&[]);
    (env, admin, address)
}

fn authorize(env: &Env, address: &Address, contract: &Address, name: &str, args: Vec<Val>) {
    env.mock_auths(&[MockAuth {
        address,
        invoke: &MockAuthInvoke {
            contract,
            fn_name: name,
            args,
            sub_invokes: &[],
        },
    }]);
}

#[test]
fn nomination_requires_current_authorization_and_acceptance_requires_the_exact_successor() {
    let (env, admin, address) = register();
    let client = zyronix_sdk::ZyronixClient::new(&env, &address);
    let successor = Address::generate(&env);
    let other = Address::generate(&env);
    assert_eq!(client.admin(), admin);
    assert_eq!(client.pending_admin(), None);

    authorize(
        &env,
        &other,
        &address,
        "nominate_admin",
        (&successor, 110u32).into_val(&env),
    );
    assert!(client.try_nominate_admin(&successor, &110).is_err());
    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&successor, 110u32).into_val(&env),
    );
    assert!(client.try_nominate_admin(&other, &110).is_err());
    assert_eq!(client.pending_admin(), None);

    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&successor, 110u32).into_val(&env),
    );
    let id = client.nominate_admin(&successor, &110);
    assert_eq!(id, 1);
    assert_eq!(client.admin(), admin);
    let pending = client.pending_admin().unwrap();
    assert_eq!(pending.successor, successor);
    assert_eq!(pending.expires_at, 110);

    authorize(&env, &admin, &address, "accept_admin", (id,).into_val(&env));
    assert!(client.try_accept_admin(&id).is_err());
    authorize(&env, &other, &address, "accept_admin", (id,).into_val(&env));
    assert!(client.try_accept_admin(&id).is_err());
    assert_eq!(client.admin(), admin);
    assert_eq!(client.pending_admin(), Some(pending));

    authorize(
        &env,
        &successor,
        &address,
        "accept_admin",
        (id,).into_val(&env),
    );
    client.accept_admin(&id);
    assert_eq!(client.admin(), successor);
    assert_eq!(client.pending_admin(), None);
    assert_eq!(
        client.try_accept_admin(&id),
        Err(Ok(Error::StaleNomination))
    );

    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&other, 120u32).into_val(&env),
    );
    assert!(client.try_nominate_admin(&other, &120).is_err());
    authorize(
        &env,
        &successor,
        &address,
        "nominate_admin",
        (&other, 120u32).into_val(&env),
    );
    assert_eq!(client.nominate_admin(&other, &120), 2);
}

#[test]
fn cancellation_replacement_expiry_and_invalid_successors_fail_closed() {
    let (env, admin, address) = register();
    let client = ZyronixClient::new(&env, &address);
    let successor = Address::generate(&env);
    let other = Address::generate(&env);
    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&admin, 110u32).into_val(&env),
    );
    assert_eq!(
        client.try_nominate_admin(&admin, &110),
        Err(Ok(Error::InvalidNomination))
    );
    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&address, 110u32).into_val(&env),
    );
    assert_eq!(
        client.try_nominate_admin(&address, &110),
        Err(Ok(Error::InvalidNomination))
    );
    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&successor, 100u32).into_val(&env),
    );
    assert_eq!(
        client.try_nominate_admin(&successor, &100),
        Err(Ok(Error::InvalidNomination))
    );

    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&successor, 110u32).into_val(&env),
    );
    let first = client.nominate_admin(&successor, &110);
    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&successor, 115u32).into_val(&env),
    );
    let replacement = client.nominate_admin(&successor, &115);
    assert_eq!(replacement, first + 1);
    authorize(
        &env,
        &successor,
        &address,
        "accept_admin",
        (first,).into_val(&env),
    );
    assert_eq!(
        client.try_accept_admin(&first),
        Err(Ok(Error::StaleNomination))
    );
    authorize(
        &env,
        &admin,
        &address,
        "cancel_admin",
        (first,).into_val(&env),
    );
    assert_eq!(
        client.try_cancel_admin(&first),
        Err(Ok(Error::StaleNomination))
    );
    authorize(
        &env,
        &other,
        &address,
        "cancel_admin",
        (replacement,).into_val(&env),
    );
    assert!(client.try_cancel_admin(&replacement).is_err());
    assert_eq!(client.pending_admin().unwrap().id, replacement);
    authorize(
        &env,
        &admin,
        &address,
        "cancel_admin",
        (replacement,).into_val(&env),
    );
    client.cancel_admin(&replacement);
    authorize(
        &env,
        &successor,
        &address,
        "accept_admin",
        (replacement,).into_val(&env),
    );
    assert_eq!(
        client.try_accept_admin(&replacement),
        Err(Ok(Error::StaleNomination))
    );

    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&successor, 105u32).into_val(&env),
    );
    let expiring = client.nominate_admin(&successor, &105);
    env.ledger().set_sequence_number(105);
    authorize(
        &env,
        &successor,
        &address,
        "accept_admin",
        (expiring,).into_val(&env),
    );
    assert_eq!(
        client.try_accept_admin(&expiring),
        Err(Ok(Error::InvalidNomination))
    );
    assert_eq!(client.admin(), admin);
    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&other, 107u32).into_val(&env),
    );
    let final_id = client.nominate_admin(&other, &107);
    env.ledger().set_sequence_number(106);
    authorize(
        &env,
        &other,
        &address,
        "accept_admin",
        (final_id,).into_val(&env),
    );
    client.accept_admin(&final_id);
    assert_eq!(client.admin(), other);
}

#[contracttype(export = false)]
enum LegacyKey {
    Admin,
    Profile(BytesN<32>),
    Policy(BytesN<32>),
    Certificate(BytesN<32>),
}

#[contracttype(export = false)]
struct LegacyStoredProfile {
    profile: Profile,
    active: bool,
}

fn legacy_profile(env: &Env) -> LegacyStoredProfile {
    LegacyStoredProfile {
        active: true,
        profile: Profile {
            model: BytesN::from_array(env, &[0; 32]),
            benchmark: BytesN::from_array(env, &[0; 32]),
            circuit: BytesN::from_array(env, &[0; 32]),
            key: VerifyingKey {
                alpha: BytesN::from_array(env, &[0; 64]),
                beta: BytesN::from_array(env, &[0; 128]),
                gamma: BytesN::from_array(env, &[0; 128]),
                delta: BytesN::from_array(env, &[0; 128]),
                ic: vec![env],
            },
        },
    }
}

#[test]
fn policy_history_preserves_legacy_rules_and_applies_live_profile_and_certificate_state() {
    let (env, admin, address) = register();
    let client = ZyronixClient::new(&env, &address);
    let subject = Address::generate(&env);
    let policy_id = BytesN::from_array(&env, &[1; 32]);
    let missing_policy_id = BytesN::from_array(&env, &[2; 32]);
    let profile_id = BytesN::from_array(&env, &[3; 32]);
    let certificate = BytesN::from_array(&env, &[4; 32]);
    let expiring_cert = BytesN::from_array(&env, &[5; 32]);
    let unversioned_policy = BytesN::from_array(&env, &[7; 32]);
    let fresh_cert = BytesN::from_array(&env, &[6; 32]);

    let policy = Policy {
        profile: profile_id.clone(),
        min_score: 4,
        max_age_ledgers: 10,
        active: true,
    };
    let stored_cert = Certificate {
        subject: subject.clone(),
        profile: profile_id.clone(),
        score: 4,
        issued_at: 100,
        evidence: U256::from_u32(&env, 1),
        nonce: BytesN::from_array(&env, &[0; 32]),
        revoked: false,
    };
    env.as_contract(&address, || {
        let legacy_admin: Address = env.storage().instance().get(&LegacyKey::Admin).unwrap();
        assert_eq!(legacy_admin, admin);
        let storage = env.storage().persistent();
        storage.set(&LegacyKey::Policy(policy_id.clone()), &policy);
        storage.set(&LegacyKey::Policy(unversioned_policy.clone()), &policy);
        storage.set(
            &LegacyKey::Profile(profile_id.clone()),
            &legacy_profile(&env),
        );
        for (id, issued_at) in [
            (&certificate, 100),
            (&expiring_cert, 100),
            (&fresh_cert, 104),
        ] {
            let mut entry = stored_cert.clone();
            entry.issued_at = issued_at;
            storage.set(&LegacyKey::Certificate(id.clone()), &entry);
        }
    });
    assert!(client.satisfies(&policy_id, &certificate, &subject));
    assert_eq!(client.policy_head(&policy_id), None);
    assert_eq!(client.policy_version(&policy_id, &0), None);
    assert!(!client.satisfies_version(&policy_id, &1, &certificate, &subject));

    let mut inactive = policy.clone();
    inactive.active = false;
    assert!(client.try_set_policy(&policy_id, &inactive).is_err());
    authorize(
        &env,
        &admin,
        &address,
        "set_policy",
        (&policy_id, &inactive).into_val(&env),
    );
    client.set_policy(&policy_id, &inactive);
    assert_eq!(client.policy_head(&policy_id), Some(2));
    assert_eq!(client.policy_version(&policy_id, &1), Some(policy.clone()));
    assert_eq!(
        client.policy_version(&policy_id, &2),
        Some(inactive.clone())
    );
    assert_eq!(client.policy(&policy_id), Some(inactive.clone()));
    assert!(!client.satisfies(&policy_id, &certificate, &subject));
    assert!(client.satisfies_version(&policy_id, &1, &certificate, &subject));
    assert!(!client.satisfies_version(&policy_id, &2, &certificate, &subject));
    assert!(!client.satisfies_version(&missing_policy_id, &1, &certificate, &subject));
    assert!(!client.satisfies_version(&policy_id, &1, &certificate, &admin));

    authorize(
        &env,
        &admin,
        &address,
        "set_policy",
        (&policy_id, &inactive).into_val(&env),
    );
    client.set_policy(&policy_id, &inactive);
    assert_eq!(client.policy_head(&policy_id), Some(2));
    assert_eq!(client.policy_version(&policy_id, &3), None);
    authorize(
        &env,
        &admin,
        &address,
        "set_policy",
        (&missing_policy_id, &policy).into_val(&env),
    );
    client.set_policy(&missing_policy_id, &policy);
    assert_eq!(client.policy_head(&missing_policy_id), Some(1));

    assert_eq!(client.policy_head(&unversioned_policy), None);
    authorize(
        &env,
        &admin,
        &address,
        "set_policy",
        (&unversioned_policy, &policy).into_val(&env),
    );
    client.set_policy(&unversioned_policy, &policy);
    assert_eq!(client.policy_head(&unversioned_policy), Some(1));
    assert_eq!(
        client.policy_version(&unversioned_policy, &1),
        Some(policy.clone())
    );
    assert_eq!(client.policy_version(&unversioned_policy, &2), None);

    authorize(
        &env,
        &admin,
        &address,
        "revoke",
        (&certificate,).into_val(&env),
    );
    client.revoke(&certificate);
    assert!(!client.satisfies_version(&policy_id, &1, &certificate, &subject));
    assert!(client.satisfies_version(&policy_id, &1, &expiring_cert, &subject));
    env.ledger().set_sequence_number(110);
    assert!(client.satisfies_version(&policy_id, &1, &expiring_cert, &subject));
    env.ledger().set_sequence_number(111);
    assert!(!client.satisfies_version(&policy_id, &1, &expiring_cert, &subject));
    assert!(client.satisfies_version(&policy_id, &1, &fresh_cert, &subject));

    authorize(
        &env,
        &admin,
        &address,
        "disable_profile",
        (&profile_id,).into_val(&env),
    );
    client.disable_profile(&profile_id);
    assert!(!client.satisfies_version(&policy_id, &1, &fresh_cert, &subject));
    assert_eq!(client.policy_version(&policy_id, &1), Some(policy));
}

#[test]
fn governance_counters_fail_without_changing_existing_state() {
    let (env, admin, address) = register();
    let client = ZyronixClient::new(&env, &address);
    let successor = Address::generate(&env);
    let policy_id = BytesN::from_array(&env, &[1; 32]);
    let profile_id = BytesN::from_array(&env, &[2; 32]);
    let policy = Policy {
        profile: profile_id.clone(),
        min_score: 4,
        max_age_ledgers: 10,
        active: true,
    };
    env.as_contract(&address, || {
        env.storage()
            .instance()
            .set(&GovernanceKey::AdminSequence, &u32::MAX);
        let storage = env.storage().persistent();
        storage.set(&GovernanceKey::PolicyHead(policy_id.clone()), &u32::MAX);
        storage.set(
            &GovernanceKey::PolicyVersion(policy_id.clone(), u32::MAX),
            &policy,
        );
        storage.set(&LegacyKey::Policy(policy_id.clone()), &policy);
        storage.set(
            &LegacyKey::Profile(profile_id.clone()),
            &legacy_profile(&env),
        );
    });

    authorize(
        &env,
        &admin,
        &address,
        "nominate_admin",
        (&successor, 110u32).into_val(&env),
    );
    assert_eq!(
        client.try_nominate_admin(&successor, &110),
        Err(Ok(Error::GovernanceOverflow))
    );
    assert_eq!(client.pending_admin(), None);
    assert_eq!(client.admin(), admin);

    let mut changed = policy.clone();
    changed.min_score = 3;
    authorize(
        &env,
        &admin,
        &address,
        "set_policy",
        (&policy_id, &changed).into_val(&env),
    );
    assert_eq!(
        client.try_set_policy(&policy_id, &changed),
        Err(Ok(Error::GovernanceOverflow))
    );
    assert_eq!(client.policy_head(&policy_id), Some(u32::MAX));
    assert_eq!(client.policy(&policy_id), Some(policy.clone()));
    assert_eq!(client.policy_version(&policy_id, &u32::MAX), Some(policy));
}
