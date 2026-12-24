//! Testudo Governor: quantum-safe fleet upgrade governor.
//!
//! Owns CAP-85 executable references, one per fleet `tag`. One write
//! flips a whole fleet atomically; fleets under different tags are
//! independent.
//!
//! M-of-N approvals (2026-12-24): creating a fleet, flipping a fleet,
//! rotating the signer set, and registering/using fleet templates
//! each require `threshold` distinct ML-DSA-65 (FIPS 204, CAP-87)
//! approvals from the stored signer set, verified on-chain. A single
//! leaked signer key is insufficient when threshold > 1. There is NO
//! classic-key path for those actions; classic admin only deploys
//! fleet instances. TTL extension is permissionless.
//!
//! BREAKING CHANGE vs single-key governor: constructor takes
//! (admin, signers: Vec<BytesN<1952>>, threshold: u32) and gated
//! methods take Vec<Approval> { signer_index, signature } instead of
//! one signature. Previously deployed governors are unaffected
//! (immutable code); drivers/console must target new governors with
//! the new ABI. Upgrade/create payload bytes are unchanged, so
//! existing pq-signer sign/sign-create output is reusable per signer.
//!
//! Payloads (domain-separated, bind governor+params+shared nonce):
//!   upgrade: "testudo-upgrade-v1:" gov ":" tag ":" wasm ":" nonceBE
//!   create:  "testudo-create-fleet-v1:" gov ":" tag ":" wasm ":" nonceBE
//!   rotate:  "testudo-rotate-signers-v2:" gov ":" thresholdBE
//!              ":" countBE (":" pubkey)* ":" nonceBE
//!   template:"testudo-register-template-v1:" gov ":" name ":" wasm ":" nonceBE
//!   from-tpl:"testudo-create-from-template-v1:" gov ":" tag ":" name
//!              ":" wasm ":" nonceBE
//! Rotation also requires a countersignature from EVERY new signer
//! over the rotate payload (proof of possession; no garbage set).
//!
//! Fleet templates: quorum-gated named Wasm hashes (e.g. vaults /
//! payments / game presets). A template only pre-names code; creating
//! a fleet from it is still quorum-gated and binds resolved Wasm.
//!
//! Experimental: not audited, testnet only.
#![no_std]
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, Bytes, BytesN,
    ContractExecutable, ContractExecutableRef, Env, Map, String, Vec,
};
pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;
pub const MAX_SIGNERS: u32 = 7;
pub const UPGRADE_CONTEXT: &[u8] = b"testudo-upgrade-v1";
pub const CREATE_CONTEXT: &[u8] = b"testudo-create-fleet-v1";
pub const ROTATE_CONTEXT: &[u8] = b"testudo-rotate-signers-v2";
pub const TEMPLATE_CONTEXT: &[u8] = b"testudo-register-template-v1";
pub const FROM_TEMPLATE_CONTEXT: &[u8] = b"testudo-create-from-template-v1";

#[derive(Clone)]
#[contracttype]
pub struct Approval {
    pub signer_index: u32,
    pub signature: BytesN<SIGNATURE_LEN>,
}
#[derive(Clone)]
#[contracttype]
pub enum DataKey { Admin, Signers, Threshold, Nonce, Tags, Templates, TemplateNames }

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum GovernorError {
    BadNonce = 1,
    FleetExists = 2,
    UnknownFleet = 3,
    InvalidTag = 4,
    InvalidQuorum = 5,
    InsufficientApprovals = 6,
    DuplicateSigner = 7,
    UnknownSigner = 8,
    TemplateExists = 9,
    UnknownTemplate = 10,
}
#[contractevent] pub struct FleetCreated { #[topic] pub tag: String, pub wasm: BytesN<32>, pub nonce: u64 }
#[contractevent] pub struct FleetDeployed { #[topic] pub tag: String, pub instance: Address }
#[contractevent] pub struct Upgraded { #[topic] pub tag: String, pub wasm: BytesN<32>, pub nonce: u64 }
#[contractevent] pub struct SignersRotated { pub signer_set_sha256: BytesN<32>, pub threshold: u32, pub nonce: u64 }
#[contractevent] pub struct TemplateRegistered { #[topic] pub name: String, pub wasm: BytesN<32>, pub nonce: u64 }
#[contractevent] pub struct TtlExtended { #[topic] pub tag: String, pub extend_to: u32 }

#[contract]
pub struct Governor;

#[contractimpl]
impl Governor {
    pub fn __constructor(env: Env, admin: Address, signers: Vec<BytesN<PUBLIC_KEY_LEN>>, threshold: u32) {
        Self::check_quorum(&signers, threshold).expect("invalid quorum");
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Signers, &signers);
        env.storage().instance().set(&DataKey::Threshold, &threshold);
        env.storage().instance().set(&DataKey::Nonce, &0u64);
        env.storage().instance().set(&DataKey::Tags, &Vec::<String>::new(&env));
        env.storage().instance().set(&DataKey::Templates, &Map::<String, BytesN<32>>::new(&env));
        env.storage().instance().set(&DataKey::TemplateNames, &Vec::<String>::new(&env));
    }
    pub fn create_fleet(env: Env, tag: String, initial_wasm: BytesN<32>, nonce: u64, approvals: Vec<Approval>) -> Result<u64, GovernorError> {
        Self::check_nonce(&env, nonce)?; Self::check_tag(&tag)?;
        if env.executable_refs().has(&tag) { return Err(GovernorError::FleetExists); }
        let payload = create_payload(&env, &tag, &initial_wasm, nonce);
        Self::verify_quorum(&env, &payload, CREATE_CONTEXT, &approvals)?;
        env.executable_refs().set(&tag, &initial_wasm);
        let mut tags: Vec<String> = env.storage().instance().get(&DataKey::Tags).unwrap();
        tags.push_back(tag.clone()); env.storage().instance().set(&DataKey::Tags, &tags);
        let next = Self::bump_nonce(&env);
        FleetCreated { tag, wasm: initial_wasm, nonce }.publish(&env); Ok(next)
    }
    pub fn register_template(env: Env, name: String, wasm: BytesN<32>, nonce: u64, approvals: Vec<Approval>) -> Result<u64, GovernorError> {
        Self::check_nonce(&env, nonce)?; Self::check_tag(&name)?;
        let mut templates: Map<String, BytesN<32>> = env.storage().instance().get(&DataKey::Templates).unwrap();
        if templates.contains_key(name.clone()) { return Err(GovernorError::TemplateExists); }
        let payload = template_payload(&env, &name, &wasm, nonce);
        Self::verify_quorum(&env, &payload, TEMPLATE_CONTEXT, &approvals)?;
        templates.set(name.clone(), wasm.clone());
        env.storage().instance().set(&DataKey::Templates, &templates);
        let mut names: Vec<String> = env.storage().instance().get(&DataKey::TemplateNames).unwrap();
        names.push_back(name.clone()); env.storage().instance().set(&DataKey::TemplateNames, &names);
        let next = Self::bump_nonce(&env);
        TemplateRegistered { name, wasm, nonce }.publish(&env); Ok(next)
    }
    pub fn create_fleet_from_template(env: Env, tag: String, template: String, nonce: u64, approvals: Vec<Approval>) -> Result<u64, GovernorError> {
        Self::check_nonce(&env, nonce)?; Self::check_tag(&tag)?; Self::check_tag(&template)?;
        if env.executable_refs().has(&tag) { return Err(GovernorError::FleetExists); }
        let templates: Map<String, BytesN<32>> = env.storage().instance().get(&DataKey::Templates).unwrap();
        let wasm = templates.get(template.clone()).ok_or(GovernorError::UnknownTemplate)?;
        let payload = from_template_payload(&env, &tag, &template, &wasm, nonce);
        Self::verify_quorum(&env, &payload, FROM_TEMPLATE_CONTEXT, &approvals)?;
        env.executable_refs().set(&tag, &wasm);
        let mut tags: Vec<String> = env.storage().instance().get(&DataKey::Tags).unwrap();
        tags.push_back(tag.clone()); env.storage().instance().set(&DataKey::Tags, &tags);
        let next = Self::bump_nonce(&env);
        FleetCreated { tag, wasm, nonce }.publish(&env); Ok(next)
    }
    pub fn deploy_fleet(env: Env, tag: String, salt: BytesN<32>, name: String, initial_counter: u64) -> Result<Address, GovernorError> {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        if !env.executable_refs().has(&tag) { return Err(GovernorError::UnknownFleet); }
        let instance = env.deployer().with_current_contract(salt).deploy_contract(
            ContractExecutable::ExternalRef(ContractExecutableRef { owner: env.current_contract_address(), tag: tag.clone() }),
            (name, initial_counter));
        FleetDeployed { tag, instance: instance.clone() }.publish(&env); Ok(instance)
    }
    pub fn upgrade(env: Env, tag: String, new_wasm: BytesN<32>, nonce: u64, approvals: Vec<Approval>) -> Result<u64, GovernorError> {
        Self::check_nonce(&env, nonce)?;
        if !env.executable_refs().has(&tag) { return Err(GovernorError::UnknownFleet); }
        let payload = upgrade_payload(&env, &tag, &new_wasm, nonce);
        Self::verify_quorum(&env, &payload, UPGRADE_CONTEXT, &approvals)?;
        env.executable_refs().set(&tag, &new_wasm);
        let next = Self::bump_nonce(&env);
        Upgraded { tag, wasm: new_wasm, nonce }.publish(&env); Ok(next)
    }
    /// Replace signer set+threshold. Current quorum approves; EVERY
    /// new signer countersigns (indices into new set, all covered).
    pub fn rotate_signers(env: Env, new_signers: Vec<BytesN<PUBLIC_KEY_LEN>>, new_threshold: u32, nonce: u64, approvals: Vec<Approval>, countersignatures: Vec<Approval>) -> Result<u64, GovernorError> {
        Self::check_nonce(&env, nonce)?;
        Self::check_quorum(&new_signers, new_threshold)?;
        let payload = rotate_payload(&env, &new_signers, new_threshold, nonce);
        Self::verify_quorum(&env, &payload, ROTATE_CONTEXT, &approvals)?;
        Self::verify_all(&env, &new_signers, &payload, ROTATE_CONTEXT, &countersignatures)?;
        env.storage().instance().set(&DataKey::Signers, &new_signers);
        env.storage().instance().set(&DataKey::Threshold, &new_threshold);
        let next = Self::bump_nonce(&env);
        SignersRotated { signer_set_sha256: Self::signer_set_sha256(&env, &new_signers, new_threshold), threshold: new_threshold, nonce }.publish(&env);
        Ok(next)
    }
    pub fn extend_ttl(env: Env, tag: String, threshold: u32, extend_to: u32) -> Result<(), GovernorError> {
        if !env.executable_refs().has(&tag) { return Err(GovernorError::UnknownFleet); }
        env.executable_refs().extend_ttl(&tag, threshold, extend_to);
        env.storage().instance().extend_ttl(threshold, extend_to);
        TtlExtended { tag, extend_to }.publish(&env); Ok(())
    }
    pub fn nonce(env: Env) -> u64 { env.storage().instance().get(&DataKey::Nonce).unwrap() }
    pub fn admin(env: Env) -> Address { env.storage().instance().get(&DataKey::Admin).unwrap() }
    pub fn fleets(env: Env) -> Vec<String> { env.storage().instance().get(&DataKey::Tags).unwrap() }
    pub fn current_wasm(env: Env, tag: String) -> Option<BytesN<32>> { env.executable_refs().get(&tag) }
    pub fn threshold(env: Env) -> u32 { env.storage().instance().get(&DataKey::Threshold).unwrap() }
    pub fn signer_count(env: Env) -> u32 { let s: Vec<BytesN<PUBLIC_KEY_LEN>> = env.storage().instance().get(&DataKey::Signers).unwrap(); s.len() }
    pub fn templates(env: Env) -> Vec<String> { env.storage().instance().get(&DataKey::TemplateNames).unwrap() }
    pub fn template_wasm(env: Env, name: String) -> Option<BytesN<32>> {
        let t: Map<String, BytesN<32>> = env.storage().instance().get(&DataKey::Templates).unwrap(); t.get(name)
    }
    /// SHA-256 over threshold||count||pubkeys: confirm live set cheaply.
    pub fn signer_set_sha256_view(env: Env) -> BytesN<32> {
        let s: Vec<BytesN<PUBLIC_KEY_LEN>> = env.storage().instance().get(&DataKey::Signers).unwrap();
        let t: u32 = env.storage().instance().get(&DataKey::Threshold).unwrap();
        Self::signer_set_sha256(&env, &s, t)
    }
    /// Back-compat name: now hash of signer SET (not one key).
    pub fn pq_pubkey_sha256(env: Env) -> BytesN<32> { Self::signer_set_sha256_view(env) }
}
impl Governor {
    fn check_quorum(signers: &Vec<BytesN<PUBLIC_KEY_LEN>>, threshold: u32) -> Result<(), GovernorError> {
        if signers.is_empty() || signers.len() > MAX_SIGNERS || threshold == 0 || threshold > signers.len() {
            return Err(GovernorError::InvalidQuorum);
        }
        for i in 0..signers.len() { for j in (i+1)..signers.len() {
            if signers.get(i).unwrap() == signers.get(j).unwrap() { return Err(GovernorError::InvalidQuorum); }
        }}
        Ok(())
    }
    fn check_nonce(env: &Env, nonce: u64) -> Result<(), GovernorError> {
        if nonce != env.storage().instance().get::<_, u64>(&DataKey::Nonce).unwrap() { return Err(GovernorError::BadNonce); } Ok(())
    }
    fn bump_nonce(env: &Env) -> u64 {
        let next = env.storage().instance().get::<_, u64>(&DataKey::Nonce).unwrap() + 1;
        env.storage().instance().set(&DataKey::Nonce, &next); next
    }
    fn verify_quorum(env: &Env, payload: &Bytes, context: &[u8], approvals: &Vec<Approval>) -> Result<(), GovernorError> {
        let signers: Vec<BytesN<PUBLIC_KEY_LEN>> = env.storage().instance().get(&DataKey::Signers).unwrap();
        let threshold: u32 = env.storage().instance().get(&DataKey::Threshold).unwrap();
        if approvals.len() < threshold { return Err(GovernorError::InsufficientApprovals); }
        Self::verify_distinct(env, &signers, payload, context, approvals)
    }
    fn verify_all(env: &Env, signers: &Vec<BytesN<PUBLIC_KEY_LEN>>, payload: &Bytes, context: &[u8], approvals: &Vec<Approval>) -> Result<(), GovernorError> {
        if approvals.len() != signers.len() { return Err(GovernorError::InsufficientApprovals); }
        Self::verify_distinct(env, signers, payload, context, approvals)
    }
    fn verify_distinct(env: &Env, signers: &Vec<BytesN<PUBLIC_KEY_LEN>>, payload: &Bytes, context: &[u8], approvals: &Vec<Approval>) -> Result<(), GovernorError> {
        for i in 0..approvals.len() {
            let a = approvals.get(i).unwrap();
            if a.signer_index >= signers.len() { return Err(GovernorError::UnknownSigner); }
            for j in (i+1)..approvals.len() {
                if approvals.get(j).unwrap().signer_index == a.signer_index { return Err(GovernorError::DuplicateSigner); }
            }
            Self::verify_with(env, &signers.get(a.signer_index).unwrap(), payload, context, &a.signature);
        } Ok(())
    }
    fn verify_with(env: &Env, public_key: &BytesN<PUBLIC_KEY_LEN>, payload: &Bytes, context: &[u8], signature: &BytesN<SIGNATURE_LEN>) {
        env.crypto().ml_dsa_65_verify(public_key, payload, signature, &Bytes::from_slice(env, context));
    }
    fn check_tag(tag: &String) -> Result<(), GovernorError> {
        let bytes = tag.to_bytes();
        if bytes.is_empty() || bytes.len() > 64 { return Err(GovernorError::InvalidTag); }
        for i in 0..bytes.len() { if bytes.get(i).unwrap() == b':' { return Err(GovernorError::InvalidTag); } } Ok(())
    }
    fn signer_set_sha256(env: &Env, signers: &Vec<BytesN<PUBLIC_KEY_LEN>>, threshold: u32) -> BytesN<32> {
        let mut buf = Bytes::from_slice(env, &threshold.to_be_bytes());
        buf.append(&Bytes::from_slice(env, &signers.len().to_be_bytes()));
        for i in 0..signers.len() { buf.append(&Bytes::from_slice(env, &signers.get(i).unwrap().to_array())); }
        env.crypto().sha256(&buf).into()
    }
}
fn payload_prefix(env: &Env, domain: &[u8]) -> Bytes {
    let mut p = Bytes::from_slice(env, domain);
    p.append(&env.current_contract_address().to_string().to_bytes()); p
}
fn append_nonce(env: &Env, p: &mut Bytes, nonce: u64) {
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &nonce.to_be_bytes()));
}
pub fn upgrade_payload(env: &Env, tag: &String, new_wasm: &BytesN<32>, nonce: u64) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-upgrade-v1:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&tag.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &new_wasm.to_array()));
    append_nonce(env, &mut p, nonce); p
}
pub fn create_payload(env: &Env, tag: &String, initial_wasm: &BytesN<32>, nonce: u64) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-create-fleet-v1:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&tag.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &initial_wasm.to_array()));
    append_nonce(env, &mut p, nonce); p
}
pub fn rotate_payload(env: &Env, new_signers: &Vec<BytesN<PUBLIC_KEY_LEN>>, new_threshold: u32, nonce: u64) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-rotate-signers-v2:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &new_threshold.to_be_bytes()));
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &new_signers.len().to_be_bytes()));
    for i in 0..new_signers.len() {
        p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &new_signers.get(i).unwrap().to_array()));
    }
    append_nonce(env, &mut p, nonce); p
}
pub fn template_payload(env: &Env, name: &String, wasm: &BytesN<32>, nonce: u64) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-register-template-v1:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&name.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &wasm.to_array()));
    append_nonce(env, &mut p, nonce); p
}
pub fn from_template_payload(env: &Env, tag: &String, template: &String, wasm: &BytesN<32>, nonce: u64) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-create-from-template-v1:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&tag.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&template.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &wasm.to_array()));
    append_nonce(env, &mut p, nonce); p
}
mod test;
mod ttl_test;
