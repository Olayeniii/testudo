//! Testudo Governor: quantum-safe fleet upgrade governor.
//!
//! The governor owns CAP-85 executable reference entries, one per fleet
//! `tag`. Every fleet contract deployed against
//! `ExternalRef { owner: governor, tag }` runs whatever Wasm hash that
//! entry points at, so one write to the entry upgrades that whole
//! fleet atomically — all of them move, or none of them do. Fleets
//! under different tags are independent: flipping one never touches
//! another.
//!
//! Every state-changing governor action that matters — creating a
//! fleet reference, flipping a fleet to new Wasm, and rotating the
//! approval key itself — is gated by an ML-DSA-65 (FIPS 204, CAP-87)
//! signature verified on-chain with `env.crypto().ml_dsa_65_verify`.
//! There is deliberately NO classic-key path for any of them: a leaked
//! Ed25519 admin key alone cannot create, upgrade, or re-key a fleet.
//! The classic admin key only gates deploying new fleet instances
//! (deployment is not the dangerous operation; upgrading is), and TTL
//! extension is permissionless so anyone can keep entries alive.
//!
//! Signed payloads are domain-separated per action (distinct ML-DSA
//! context strings and payload prefixes) and bind governor + action
//! parameters + a shared monotonic nonce, so an approval cannot be
//! replayed, reused across actions, or reused across governors/tags:
//!   upgrade: "testudo-upgrade-v1:" || governor || ":" || tag || ":"
//!              || new_wasm (32 raw bytes) || ":" || nonce (u64 BE)
//!   create:  "testudo-create-fleet-v1:" || governor || ":" || tag
//!              || ":" || initial_wasm (32 raw) || ":" || nonce (u64 BE)
//!   rotate:  "testudo-rotate-key-v1:" || governor || ":"
//!              || new_pubkey (1952 raw bytes) || ":" || nonce (u64 BE)
//!
//! Experimental: not audited, testnet only.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, Bytes, BytesN,
    ContractExecutable, ContractExecutableRef, Env, String, Vec,
};

pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;
pub const UPGRADE_CONTEXT: &[u8] = b"testudo-upgrade-v1";
pub const CREATE_CONTEXT: &[u8] = b"testudo-create-fleet-v1";
pub const ROTATE_CONTEXT: &[u8] = b"testudo-rotate-key-v1";

#[derive(Clone)]
#[contracttype]
pub enum DataKey {
    Admin,
    PqPubkey,
    Nonce,
    Tags,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum GovernorError {
    /// Approval nonce does not match the governor's current nonce
    /// (stale or replayed approval).
    BadNonce = 1,
    /// A fleet reference with this tag already exists.
    FleetExists = 2,
    /// No fleet reference with this tag exists.
    UnknownFleet = 3,
    /// Tag is empty or contains ':' (payload separator / operator
    /// confusion hardening; stress lane 2026-12-23).
    InvalidTag = 4,
}

#[contractevent]
pub struct FleetCreated {
    #[topic]
    pub tag: String,
    pub wasm: BytesN<32>,
    pub nonce: u64,
}

#[contractevent]
pub struct FleetDeployed {
    #[topic]
    pub tag: String,
    pub instance: Address,
}

#[contractevent]
pub struct Upgraded {
    #[topic]
    pub tag: String,
    pub wasm: BytesN<32>,
    pub nonce: u64,
}

#[contractevent]
pub struct KeyRotated {
    pub new_pubkey_sha256: BytesN<32>,
    pub nonce: u64,
}

#[contractevent]
pub struct TtlExtended {
    #[topic]
    pub tag: String,
    pub extend_to: u32,
}

#[contract]
pub struct Governor;

#[contractimpl]
impl Governor {
    /// `admin` is the classic (Ed25519) account allowed to deploy fleet
    /// instances. It has NO upgrade, creation, or rotation authority.
    /// `pq_pubkey` is the ML-DSA-65 verifying key whose signatures
    /// authorize those actions.
    pub fn __constructor(env: Env, admin: Address, pq_pubkey: BytesN<PUBLIC_KEY_LEN>) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::PqPubkey, &pq_pubkey);
        env.storage().instance().set(&DataKey::Nonce, &0u64);
        env.storage()
            .instance()
            .set(&DataKey::Tags, &Vec::<String>::new(&env));
    }

    /// Create a new fleet reference `tag` pointing at `initial_wasm`
    /// (must already be uploaded). PQ-gated: the classic admin cannot
    /// spawn a fleet under the governor's identity on its own.
    pub fn create_fleet(
        env: Env,
        tag: String,
        initial_wasm: BytesN<32>,
        nonce: u64,
        signature: BytesN<SIGNATURE_LEN>,
    ) -> Result<u64, GovernorError> {
        Self::check_nonce(&env, nonce)?;
        Self::check_tag(&tag)?;
        if env.executable_refs().has(&tag) {
            return Err(GovernorError::FleetExists);
        }
        let payload = create_payload(&env, &tag, &initial_wasm, nonce);
        Self::verify(&env, &payload, CREATE_CONTEXT, &signature);

        env.executable_refs().set(&tag, &initial_wasm);
        let mut tags: Vec<String> = env.storage().instance().get(&DataKey::Tags).unwrap();
        tags.push_back(tag.clone());
        env.storage().instance().set(&DataKey::Tags, &tags);
        let next = Self::bump_nonce(&env);
        FleetCreated {
            tag,
            wasm: initial_wasm,
            nonce,
        }
        .publish(&env);
        Ok(next)
    }

    /// Deploy a new instance of fleet `tag`; its executable is this
    /// governor's reference entry for that tag. Classic-admin gated.
    pub fn deploy_fleet(
        env: Env,
        tag: String,
        salt: BytesN<32>,
        name: String,
        initial_counter: u64,
    ) -> Result<Address, GovernorError> {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        if !env.executable_refs().has(&tag) {
            return Err(GovernorError::UnknownFleet);
        }
        let instance = env.deployer().with_current_contract(salt).deploy_contract(
            ContractExecutable::ExternalRef(ContractExecutableRef {
                owner: env.current_contract_address(),
                tag: tag.clone(),
            }),
            (name, initial_counter),
        );
        FleetDeployed {
            tag,
            instance: instance.clone(),
        }
        .publish(&env);
        Ok(instance)
    }

    /// Flip fleet `tag` to `new_wasm`. Requires a valid ML-DSA-65
    /// approval at the governor's current `nonce`. Other fleets under
    /// this governor are untouched. A transaction signed only by a
    /// classic key, or carrying an invalid/stale approval, is rejected
    /// and nothing moves.
    pub fn upgrade(
        env: Env,
        tag: String,
        new_wasm: BytesN<32>,
        nonce: u64,
        signature: BytesN<SIGNATURE_LEN>,
    ) -> Result<u64, GovernorError> {
        Self::check_nonce(&env, nonce)?;
        if !env.executable_refs().has(&tag) {
            return Err(GovernorError::UnknownFleet);
        }
        let payload = upgrade_payload(&env, &tag, &new_wasm, nonce);
        Self::verify(&env, &payload, UPGRADE_CONTEXT, &signature);

        // One write: every contract referencing this entry runs the
        // new Wasm from its next invocation.
        env.executable_refs().set(&tag, &new_wasm);
        let next = Self::bump_nonce(&env);
        Upgraded {
            tag,
            wasm: new_wasm,
            nonce,
        }
        .publish(&env);
        Ok(next)
    }

    /// Rotate the ML-DSA-65 approval key. The CURRENT key must sign
    /// the rotation AND the NEW key must countersign the same payload
    /// (proof of possession — rotating to a garbage/typo'd key would
    /// otherwise brick the governor permanently; stress lane
    /// 2026-12-23). After it lands, approvals from the old key no
    /// longer verify. The classic admin cannot rotate.
    pub fn rotate_key(
        env: Env,
        new_pubkey: BytesN<PUBLIC_KEY_LEN>,
        nonce: u64,
        signature: BytesN<SIGNATURE_LEN>,
        new_key_signature: BytesN<SIGNATURE_LEN>,
    ) -> Result<u64, GovernorError> {
        Self::check_nonce(&env, nonce)?;
        let payload = rotate_payload(&env, &new_pubkey, nonce);
        Self::verify(&env, &payload, ROTATE_CONTEXT, &signature);
        Self::verify_with(&env, &new_pubkey, &payload, ROTATE_CONTEXT, &new_key_signature);

        env.storage()
            .instance()
            .set(&DataKey::PqPubkey, &new_pubkey);
        let next = Self::bump_nonce(&env);
        KeyRotated {
            new_pubkey_sha256: Self::pubkey_sha256(&env, &new_pubkey),
            nonce,
        }
        .publish(&env);
        Ok(next)
    }

    /// Permissionless TTL extension: extend the reference entry for
    /// `tag` and this governor's own instance entry. Anyone may pay
    /// to keep a fleet alive; extension cannot change what code runs.
    /// Fleet instances expose their own `extend_ttl`.
    pub fn extend_ttl(
        env: Env,
        tag: String,
        threshold: u32,
        extend_to: u32,
    ) -> Result<(), GovernorError> {
        if !env.executable_refs().has(&tag) {
            return Err(GovernorError::UnknownFleet);
        }
        env.executable_refs().extend_ttl(&tag, threshold, extend_to);
        env.storage().instance().extend_ttl(threshold, extend_to);
        TtlExtended { tag, extend_to }.publish(&env);
        Ok(())
    }

    pub fn nonce(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::Nonce).unwrap()
    }

    pub fn admin(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Admin).unwrap()
    }

    /// All fleet tags created under this governor.
    pub fn fleets(env: Env) -> Vec<String> {
        env.storage().instance().get(&DataKey::Tags).unwrap()
    }

    /// Wasm hash fleet `tag`'s reference currently points at.
    pub fn current_wasm(env: Env, tag: String) -> Option<BytesN<32>> {
        env.executable_refs().get(&tag)
    }

    /// SHA-256 of the current ML-DSA-65 approval public key, so
    /// operators can confirm which key is live without fetching the
    /// full 1952-byte key.
    pub fn pq_pubkey_sha256(env: Env) -> BytesN<32> {
        let public_key: BytesN<PUBLIC_KEY_LEN> =
            env.storage().instance().get(&DataKey::PqPubkey).unwrap();
        Self::pubkey_sha256(&env, &public_key)
    }
}

impl Governor {
    fn check_nonce(env: &Env, nonce: u64) -> Result<(), GovernorError> {
        let stored: u64 = env.storage().instance().get(&DataKey::Nonce).unwrap();
        if nonce != stored {
            return Err(GovernorError::BadNonce);
        }
        Ok(())
    }

    fn bump_nonce(env: &Env) -> u64 {
        let stored: u64 = env.storage().instance().get(&DataKey::Nonce).unwrap();
        let next = stored + 1;
        env.storage().instance().set(&DataKey::Nonce, &next);
        next
    }

    /// Traps (host error) if the signature does not verify against
    /// the stored ML-DSA-65 key.
    fn verify(env: &Env, payload: &Bytes, context: &[u8], signature: &BytesN<SIGNATURE_LEN>) {
        let public_key: BytesN<PUBLIC_KEY_LEN> =
            env.storage().instance().get(&DataKey::PqPubkey).unwrap();
        Self::verify_with(env, &public_key, payload, context, signature);
    }

    fn verify_with(
        env: &Env,
        public_key: &BytesN<PUBLIC_KEY_LEN>,
        payload: &Bytes,
        context: &[u8],
        signature: &BytesN<SIGNATURE_LEN>,
    ) {
        let context = Bytes::from_slice(env, context);
        env.crypto()
            .ml_dsa_65_verify(public_key, payload, signature, &context);
    }

    fn check_tag(tag: &String) -> Result<(), GovernorError> {
        let bytes = tag.to_bytes();
        if bytes.is_empty() || bytes.len() > 64 {
            return Err(GovernorError::InvalidTag);
        }
        for i in 0..bytes.len() {
            if bytes.get(i).unwrap() == b':' {
                return Err(GovernorError::InvalidTag);
            }
        }
        Ok(())
    }

    fn pubkey_sha256(env: &Env, public_key: &BytesN<PUBLIC_KEY_LEN>) -> BytesN<32> {
        env.crypto()
            .sha256(&Bytes::from_slice(env, &public_key.to_array()))
            .into()
    }
}

fn payload_prefix(env: &Env, domain: &[u8]) -> Bytes {
    let mut payload = Bytes::from_slice(env, domain);
    payload.append(&env.current_contract_address().to_string().to_bytes());
    payload
}

fn append_nonce(env: &Env, payload: &mut Bytes, nonce: u64) {
    payload.append(&Bytes::from_slice(env, b":"));
    payload.append(&Bytes::from_slice(env, &nonce.to_be_bytes()));
}

/// Exact byte payloads an ML-DSA-65 approval signs, one per action.
/// Mirrored off-chain by tools/pq-signer — keep the two in sync.
pub fn upgrade_payload(env: &Env, tag: &String, new_wasm: &BytesN<32>, nonce: u64) -> Bytes {
    let mut payload = payload_prefix(env, b"testudo-upgrade-v1:");
    payload.append(&Bytes::from_slice(env, b":"));
    payload.append(&tag.to_bytes());
    payload.append(&Bytes::from_slice(env, b":"));
    payload.append(&Bytes::from_slice(env, &new_wasm.to_array()));
    append_nonce(env, &mut payload, nonce);
    payload
}

pub fn create_payload(env: &Env, tag: &String, initial_wasm: &BytesN<32>, nonce: u64) -> Bytes {
    let mut payload = payload_prefix(env, b"testudo-create-fleet-v1:");
    payload.append(&Bytes::from_slice(env, b":"));
    payload.append(&tag.to_bytes());
    payload.append(&Bytes::from_slice(env, b":"));
    payload.append(&Bytes::from_slice(env, &initial_wasm.to_array()));
    append_nonce(env, &mut payload, nonce);
    payload
}

pub fn rotate_payload(env: &Env, new_pubkey: &BytesN<PUBLIC_KEY_LEN>, nonce: u64) -> Bytes {
    let mut payload = payload_prefix(env, b"testudo-rotate-key-v1:");
    payload.append(&Bytes::from_slice(env, b":"));
    payload.append(&Bytes::from_slice(env, &new_pubkey.to_array()));
    append_nonce(env, &mut payload, nonce);
    payload
}

mod test;
