//! Testudo fleet instance, v2. Same storage layout as v1 (name,
//! counter in instance storage) so state survives the fleet flip;
//! adds `shield_status`, which does not exist in v1 — calling it
//! successfully after the flip proves the new code is live.
#![no_std]

use soroban_sdk::{contract, contractimpl, contracttype, Env, String};

#[derive(Clone)]
#[contracttype]
pub enum DataKey {
    Name,
    Counter,
}

#[contract]
pub struct Fleet;

#[contractimpl]
impl Fleet {
    pub fn __constructor(env: Env, name: String, initial_counter: u64) {
        env.storage().instance().set(&DataKey::Name, &name);
        env.storage()
            .instance()
            .set(&DataKey::Counter, &initial_counter);
    }

    pub fn version(_env: Env) -> u32 {
        2
    }

    pub fn name(env: Env) -> String {
        env.storage().instance().get(&DataKey::Name).unwrap()
    }

    pub fn counter(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::Counter).unwrap()
    }

    pub fn increment(env: Env) -> u64 {
        let next = Self::counter(env.clone()) + 1;
        env.storage().instance().set(&DataKey::Counter, &next);
        next
    }

    /// New in v2 only.
    pub fn shield_status(env: Env) -> String {
        String::from_str(&env, "quantum-governed")
    }
    /// Permissionless TTL extension for this instance's storage entry.
    /// Anyone may pay to keep the fleet instance alive; extension
    /// cannot change its code or state. Present in both v1 and v2 so
    /// it works before and after a fleet flip.
    pub fn extend_ttl(env: Env, threshold: u32, extend_to: u32) {
        env.storage().instance().extend_ttl(threshold, extend_to);
    }

}
