#![no_std]

use soroban_sdk::{contract, contractimpl, contracttype, Address, BytesN, Env};
use zyronix_sdk::ZyronixClient;

#[contracttype]
struct TrustRule {
    verifier: Address,
    policy: BytesN<32>,
}

/// Example for applications that pin a verifier and policy during deployment.
#[contract]
pub struct PolicyGate;

#[contractimpl]
impl PolicyGate {
    pub fn __constructor(env: Env, verifier: Address, policy: BytesN<32>) {
        env.storage().instance().set(
            &soroban_sdk::symbol_short!("trust"),
            &TrustRule { verifier, policy },
        );
    }

    pub fn authorized(env: Env, certificate: BytesN<32>, agent: Address) -> bool {
        let rule: TrustRule = env
            .storage()
            .instance()
            .get(&soroban_sdk::symbol_short!("trust"))
            .unwrap();
        matches!(
            ZyronixClient::new(&env, &rule.verifier).try_satisfies(
                &rule.policy,
                &certificate,
                &agent
            ),
            Ok(Ok(true))
        )
    }
}
