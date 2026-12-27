//! Testudo example vault, v2: v1 plus an admin pause switch.
//!
//! Deployed against the governor's CAP-85 executable reference, so
//! its code is whatever the reference points at. Users deposit a
//! Stellar Asset Contract token (native XLM SAC on testnet in the
//! proof run); the vault holds the tokens and tracks per-user
//! balances. Withdrawals return tokens up to the tracked balance.
//! Balances and total live in contract storage and must survive the
//! v1 -> v2 fleet flip untouched. v2 adds an admin pause switch.
//!
//! Experimental: not audited, testnet only. No yield, no fees.
#![no_std]
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Env,
    String,
};

#[derive(Clone)]
#[contracttype]
pub enum DataKey {
    Admin,
    Token,
    Name,
    Total,
    Balance(Address),
    Paused,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    InvalidAmount = 1,
    InsufficientBalance = 2,
    Paused = 3,
}

#[contractevent]
pub struct Deposited {
    #[topic]
    pub from: Address,
    pub amount: i128,
    pub balance: i128,
}
#[contractevent]
pub struct Withdrawn {
    #[topic]
    pub to: Address,
    pub amount: i128,
    pub balance: i128,
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn __constructor(env: Env, admin: Address, token: Address, name: String) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::Name, &name);
        env.storage().instance().set(&DataKey::Total, &0i128);
    }

    pub fn version(_env: Env) -> u32 {
        2
    }
    /// New in v2: proves the flipped code is live.
    pub fn shield_status(env: Env) -> String {
        String::from_str(&env, "quantum-governed")
    }
    pub fn paused(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false)
    }
    /// New in v2: admin emergency pause. Blocks deposits and
    /// withdrawals; balances are untouched and readable while paused.
    pub fn set_paused(env: Env, paused: bool) {
        Self::admin(env.clone()).require_auth();
        env.storage().instance().set(&DataKey::Paused, &paused);
    }
    pub fn name(env: Env) -> String {
        env.storage().instance().get(&DataKey::Name).unwrap()
    }
    pub fn admin(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Admin).unwrap()
    }
    pub fn token(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Token).unwrap()
    }
    pub fn total(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::Total).unwrap()
    }
    pub fn balance(env: Env, user: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Balance(user))
            .unwrap_or(0)
    }

    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<i128, VaultError> {
        from.require_auth();
        if Self::paused(env.clone()) {
            return Err(VaultError::Paused);
        }
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        token::Client::new(&env, &Self::token(env.clone())).transfer(
            &from,
            &env.current_contract_address(),
            &amount,
        );
        let balance = Self::balance(env.clone(), from.clone()) + amount;
        env.storage()
            .persistent()
            .set(&DataKey::Balance(from.clone()), &balance);
        let total = Self::total(env.clone()) + amount;
        env.storage().instance().set(&DataKey::Total, &total);
        Deposited { from, amount, balance }.publish(&env);
        Ok(balance)
    }

    pub fn withdraw(env: Env, to: Address, amount: i128) -> Result<i128, VaultError> {
        to.require_auth();
        if Self::paused(env.clone()) {
            return Err(VaultError::Paused);
        }
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let current = Self::balance(env.clone(), to.clone());
        if amount > current {
            return Err(VaultError::InsufficientBalance);
        }
        let balance = current - amount;
        env.storage()
            .persistent()
            .set(&DataKey::Balance(to.clone()), &balance);
        let total = Self::total(env.clone()) - amount;
        env.storage().instance().set(&DataKey::Total, &total);
        token::Client::new(&env, &Self::token(env.clone())).transfer(
            &env.current_contract_address(),
            &to,
            &amount,
        );
        Withdrawn { to, amount, balance }.publish(&env);
        Ok(balance)
    }

    /// Permissionless TTL extension; cannot change code or state.
    pub fn extend_ttl(env: Env, threshold: u32, extend_to: u32) {
        env.storage().instance().extend_ttl(threshold, extend_to);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;

    fn setup() -> (Env, Address, Address, Address, VaultClient<'static>) {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let user = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(admin.clone());
        let token = sac.address();
        token::StellarAssetClient::new(&env, &token).mint(&user, &1_000);
        let id = env.register(
            Vault,
            (admin.clone(), token.clone(), String::from_str(&env, "vault-a")),
        );
        let client = VaultClient::new(&env, &id);
        (env, admin, user, token, client)
    }

    #[test]
    fn deposit_withdraw_balances_and_total() {
        let (env, _admin, user, token, client) = setup();
        assert_eq!(client.version(), 2);
        assert_eq!(client.deposit(&user, &400), 400);
        assert_eq!(client.balance(&user), 400);
        assert_eq!(client.total(), 400);
        assert_eq!(token::Client::new(&env, &token).balance(&user), 600);
        assert_eq!(client.withdraw(&user, &150), 250);
        assert_eq!(client.total(), 250);
        assert_eq!(token::Client::new(&env, &token).balance(&user), 750);
    }

    #[test]
    fn rejects_zero_negative_and_overdraw() {
        let (_env, _admin, user, _token, client) = setup();
        assert_eq!(
            client.try_deposit(&user, &0),
            Err(Ok(VaultError::InvalidAmount))
        );
        assert_eq!(
            client.try_deposit(&user, &-5),
            Err(Ok(VaultError::InvalidAmount))
        );
        client.deposit(&user, &100);
        assert_eq!(
            client.try_withdraw(&user, &101),
            Err(Ok(VaultError::InsufficientBalance))
        );
        assert_eq!(client.balance(&user), 100);
        assert_eq!(client.total(), 100);
    }

    #[test]
    fn pause_blocks_moves_but_keeps_balances() {
        let (env, _admin, user, _token, client) = setup();
        client.deposit(&user, &250);
        assert!(!client.paused());
        client.set_paused(&true);
        assert!(client.paused());
        assert_eq!(
            client.try_deposit(&user, &10),
            Err(Ok(VaultError::Paused))
        );
        assert_eq!(
            client.try_withdraw(&user, &10),
            Err(Ok(VaultError::Paused))
        );
        assert_eq!(client.balance(&user), 250);
        assert_eq!(client.total(), 250);
        assert_eq!(client.shield_status(), String::from_str(&env, "quantum-governed"));
        client.set_paused(&false);
        assert_eq!(client.withdraw(&user, &250), 0);
    }

    #[test]
    fn balances_are_per_user() {
        let (env, _admin, user, token, client) = setup();
        let other = Address::generate(&env);
        token::StellarAssetClient::new(&env, &token).mint(&other, &500);
        client.deposit(&user, &300);
        client.deposit(&other, &200);
        assert_eq!(client.total(), 500);
        assert_eq!(
            client.try_withdraw(&other, &201),
            Err(Ok(VaultError::InsufficientBalance))
        );
        assert_eq!(client.withdraw(&other, &200), 0);
        assert_eq!(client.balance(&user), 300);
    }
}
