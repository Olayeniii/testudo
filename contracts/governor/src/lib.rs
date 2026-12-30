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
//! (admin, signers: Vec<BytesN<1952>>, threshold: u32,
//! countersignatures: Vec<Approval>) and gated methods take
//! Vec<Approval> { signer_index, signature } instead of one
//! signature. Previously deployed governors are unaffected
//! (immutable code); drivers/console must target new governors with
//! the new ABI. WARNING: upgrade/create payload bytes changed in v2.
//! Old pq-signer sign/sign-create output is NOT reusable: every
//! approval must be freshly signed over the network-bound payload
//! below, including epoch, per-scope nonce and expiry ledger.
//!
//! Payloads v2/v3 (domain-separated; prefix binds governor+network id,
//! tail binds epoch+per-scope nonce+expiry ledger, all big-endian):
//!   prefix:  domain gov ":" network_id
//!   tail:    ":" epochBE ":" nonceBE ":" expiryBE
//!   upgrade: prefix "testudo-upgrade-v2:" ":" tag ":" wasm tail
//!   create:  prefix "testudo-create-fleet-v2:" ":" tag ":" wasm tail
//!   rotate:  prefix "testudo-rotate-signers-v3:" ":" thresholdBE
//!              ":" countBE (":" pubkey)* tail
//!   template:prefix "testudo-register-template-v2:" ":" name ":" wasm tail
//!   from-tpl:prefix "testudo-create-from-template-v2:" ":" tag ":" name
//!              ":" wasm tail
//!   cancel:  prefix "testudo-cancel-v1:" ":" scope tail
//!   init:    "testudo-init-v2:" gov ":" admin ":" network_id ":"
//!              thresholdBE ":" countBE (":" pubkey)*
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
pub const MIN_THRESHOLD: u32 = 2;
pub const MAX_EXPIRY_WINDOW: u32 = 20_000; // ledgers, ~28 hours at 5s
pub const UPGRADE_CONTEXT: &[u8] = b"testudo-upgrade-v2";
pub const CREATE_CONTEXT: &[u8] = b"testudo-create-fleet-v2";
pub const ROTATE_CONTEXT: &[u8] = b"testudo-rotate-signers-v3";
pub const TEMPLATE_CONTEXT: &[u8] = b"testudo-register-template-v2";
pub const FROM_TEMPLATE_CONTEXT: &[u8] = b"testudo-create-from-template-v2";
pub const INIT_CONTEXT: &[u8] = b"testudo-init-v2";
pub const CANCEL_CONTEXT: &[u8] = b"testudo-cancel-v1";

#[derive(Clone)]
#[contracttype]
pub struct Approval {
    pub signer_index: u32,
    pub signature: BytesN<SIGNATURE_LEN>,
}
#[derive(Clone)]
#[contracttype]
pub enum DataKey { Admin, Signers, Threshold, Nonce, Nonces, Tags, Templates, TemplateNames, Instances }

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
    ExpiredApproval = 11,
    ExpiryTooFar = 12,
    LimitReached = 13,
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
    pub fn __constructor(env: Env, admin: Address, signers: Vec<BytesN<PUBLIC_KEY_LEN>>, threshold: u32, countersignatures: Vec<Approval>) {
        Self::check_quorum(&signers, threshold).expect("invalid quorum");
        let init = init_payload(&env, &admin, &signers, threshold);
        Self::verify_all(&env, &signers, &init, INIT_CONTEXT, &countersignatures).expect("init countersignatures");
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Signers, &signers);
        env.storage().instance().set(&DataKey::Threshold, &threshold);
        env.storage().instance().set(&DataKey::Nonce, &0u64); // epoch, bumps on rotation
        env.storage().instance().set(&DataKey::Nonces, &Map::<Bytes, u64>::new(&env));
        env.storage().instance().set(&DataKey::Tags, &Vec::<String>::new(&env));
        env.storage().instance().set(&DataKey::Templates, &Map::<String, BytesN<32>>::new(&env));
        env.storage().instance().set(&DataKey::TemplateNames, &Vec::<String>::new(&env));
        env.storage().instance().set(&DataKey::Instances, &Map::<String, Vec<Address>>::new(&env));
    }
    pub fn create_fleet(env: Env, tag: String, initial_wasm: BytesN<32>, nonce: u64, expiry_ledger: u32, approvals: Vec<Approval>) -> Result<u64, GovernorError> {
        let scope = Self::scope(&env, "create:", &tag); Self::check_nonce(&env, &scope, nonce)?; Self::check_expiry(&env, expiry_ledger)?; Self::check_tag(&tag)?;
        if env.executable_refs().has(&tag) { return Err(GovernorError::FleetExists); }
        if env.storage().instance().get::<_, Vec<String>>(&DataKey::Tags).unwrap().len() >= 32 { return Err(GovernorError::LimitReached); }
        let payload = create_payload(&env, &tag, &initial_wasm, Self::epoch(&env), nonce, expiry_ledger);
        Self::verify_quorum(&env, &payload, CREATE_CONTEXT, &approvals)?;
        env.executable_refs().set(&tag, &initial_wasm);
        let mut tags: Vec<String> = env.storage().instance().get(&DataKey::Tags).unwrap();
        tags.push_back(tag.clone()); env.storage().instance().set(&DataKey::Tags, &tags);
        let next = Self::bump_nonce(&env, &scope);
        FleetCreated { tag, wasm: initial_wasm, nonce }.publish(&env); Ok(next)
    }
    pub fn register_template(env: Env, name: String, wasm: BytesN<32>, nonce: u64, expiry_ledger: u32, approvals: Vec<Approval>) -> Result<u64, GovernorError> {
        let scope = Self::scope(&env, "template:", &name); Self::check_nonce(&env, &scope, nonce)?; Self::check_expiry(&env, expiry_ledger)?; Self::check_tag(&name)?;
        let mut templates: Map<String, BytesN<32>> = env.storage().instance().get(&DataKey::Templates).unwrap();
        if templates.contains_key(name.clone()) { return Err(GovernorError::TemplateExists); }
        if templates.len() >= 32 { return Err(GovernorError::LimitReached); }
        let payload = template_payload(&env, &name, &wasm, Self::epoch(&env), nonce, expiry_ledger);
        Self::verify_quorum(&env, &payload, TEMPLATE_CONTEXT, &approvals)?;
        templates.set(name.clone(), wasm.clone());
        env.storage().instance().set(&DataKey::Templates, &templates);
        let mut names: Vec<String> = env.storage().instance().get(&DataKey::TemplateNames).unwrap();
        names.push_back(name.clone()); env.storage().instance().set(&DataKey::TemplateNames, &names);
        let next = Self::bump_nonce(&env, &scope);
        TemplateRegistered { name, wasm, nonce }.publish(&env); Ok(next)
    }
    pub fn create_fleet_from_template(env: Env, tag: String, template: String, nonce: u64, expiry_ledger: u32, approvals: Vec<Approval>) -> Result<u64, GovernorError> {
        let scope = Self::scope(&env, "from-template:", &tag); Self::check_nonce(&env, &scope, nonce)?; Self::check_expiry(&env, expiry_ledger)?; Self::check_tag(&tag)?; Self::check_tag(&template)?;
        if env.executable_refs().has(&tag) { return Err(GovernorError::FleetExists); }
        if env.storage().instance().get::<_, Vec<String>>(&DataKey::Tags).unwrap().len() >= 32 { return Err(GovernorError::LimitReached); }
        let templates: Map<String, BytesN<32>> = env.storage().instance().get(&DataKey::Templates).unwrap();
        let wasm = templates.get(template.clone()).ok_or(GovernorError::UnknownTemplate)?;
        let payload = from_template_payload(&env, &tag, &template, &wasm, Self::epoch(&env), nonce, expiry_ledger);
        Self::verify_quorum(&env, &payload, FROM_TEMPLATE_CONTEXT, &approvals)?;
        env.executable_refs().set(&tag, &wasm);
        let mut tags: Vec<String> = env.storage().instance().get(&DataKey::Tags).unwrap();
        tags.push_back(tag.clone()); env.storage().instance().set(&DataKey::Tags, &tags);
        let next = Self::bump_nonce(&env, &scope);
        FleetCreated { tag, wasm, nonce }.publish(&env); Ok(next)
    }
    pub fn deploy_fleet(env: Env, tag: String, salt: BytesN<32>, name: String, initial_counter: u64) -> Result<Address, GovernorError> {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        if !env.executable_refs().has(&tag) { return Err(GovernorError::UnknownFleet); }
        let mut reg: Map<String, Vec<Address>> = env.storage().instance().get(&DataKey::Instances).unwrap();
        let mut list = reg.get(tag.clone()).unwrap_or(Vec::new(&env));
        if list.len() >= 64 { return Err(GovernorError::LimitReached); }
        let instance = env.deployer().with_current_contract(salt).deploy_contract(
            ContractExecutable::ExternalRef(ContractExecutableRef { owner: env.current_contract_address(), tag: tag.clone() }),
            (name, initial_counter));
        list.push_back(instance.clone()); reg.set(tag.clone(), list); env.storage().instance().set(&DataKey::Instances, &reg);
        FleetDeployed { tag, instance: instance.clone() }.publish(&env); Ok(instance)
    }
    pub fn upgrade(env: Env, tag: String, new_wasm: BytesN<32>, nonce: u64, expiry_ledger: u32, approvals: Vec<Approval>) -> Result<u64, GovernorError> {
        let scope = Self::scope(&env, "upgrade:", &tag); Self::check_nonce(&env, &scope, nonce)?; Self::check_expiry(&env, expiry_ledger)?;
        if !env.executable_refs().has(&tag) { return Err(GovernorError::UnknownFleet); }
        let payload = upgrade_payload(&env, &tag, &new_wasm, Self::epoch(&env), nonce, expiry_ledger);
        Self::verify_quorum(&env, &payload, UPGRADE_CONTEXT, &approvals)?;
        env.executable_refs().set(&tag, &new_wasm);
        let next = Self::bump_nonce(&env, &scope);
        Upgraded { tag, wasm: new_wasm, nonce }.publish(&env); Ok(next)
    }
    /// Replace signer set+threshold. Current quorum approves; EVERY
    /// new signer countersigns (indices into new set, all covered).
    pub fn rotate_signers(env: Env, new_signers: Vec<BytesN<PUBLIC_KEY_LEN>>, new_threshold: u32, nonce: u64, expiry_ledger: u32, approvals: Vec<Approval>, countersignatures: Vec<Approval>) -> Result<u64, GovernorError> {
        let scope = Bytes::from_slice(&env, b"rotate"); Self::check_nonce(&env, &scope, nonce)?; Self::check_expiry(&env, expiry_ledger)?;
        Self::check_quorum(&new_signers, new_threshold)?;
        let payload = rotate_payload(&env, &new_signers, new_threshold, Self::epoch(&env), nonce, expiry_ledger);
        Self::verify_quorum(&env, &payload, ROTATE_CONTEXT, &approvals)?;
        Self::verify_all(&env, &new_signers, &payload, ROTATE_CONTEXT, &countersignatures)?;
        env.storage().instance().set(&DataKey::Signers, &new_signers);
        env.storage().instance().set(&DataKey::Threshold, &new_threshold);
        let next = Self::bump_nonce(&env, &scope); Self::bump_epoch(&env);
        SignersRotated { signer_set_sha256: Self::signer_set_sha256(&env, &new_signers, new_threshold), threshold: new_threshold, nonce }.publish(&env);
        Ok(next)
    }
    pub fn cancel_scope(env: Env, scope: String, nonce: u64, expiry_ledger: u32, approvals: Vec<Approval>) -> Result<u64, GovernorError> {
        let sc = scope.to_bytes();
        let sb = scope.to_bytes(); let mut ok=false;
        for pre in [b"upgrade:".as_slice(),b"create:".as_slice(),b"template:".as_slice(),b"from-template:".as_slice(),b"rotate".as_slice()] {
            if sb.len()>=(pre.len() as u32) { let mut m=true; for i in 0..pre.len(){ if sb.get(i as u32).unwrap()!=pre[i]{m=false;} } if m {ok=true;} } }
        if !ok || sb.len()>80 { return Err(GovernorError::InvalidTag); }
        Self::check_nonce(&env, &sc, nonce)?; Self::check_expiry(&env, expiry_ledger)?;
        let payload = cancel_payload(&env, &scope, Self::epoch(&env), nonce, expiry_ledger);
        Self::verify_quorum(&env, &payload, CANCEL_CONTEXT, &approvals)?;
        Ok(Self::bump_nonce(&env, &sc))
    }
    pub fn instances(env: Env, tag: String) -> Vec<Address> {
        let reg: Map<String, Vec<Address>> = env.storage().instance().get(&DataKey::Instances).unwrap();
        reg.get(tag).unwrap_or(Vec::new(&env))
    }
    pub fn extend_all_ttl(env: Env, threshold: u32, extend_to: u32) {
        let tags: Vec<String> = env.storage().instance().get(&DataKey::Tags).unwrap();
        for i in 0..tags.len() { env.executable_refs().extend_ttl(&tags.get(i).unwrap(), threshold, extend_to); }
        env.storage().instance().extend_ttl(threshold, extend_to);
    }
    pub fn extend_ttl(env: Env, tag: String, threshold: u32, extend_to: u32) -> Result<(), GovernorError> {
        if !env.executable_refs().has(&tag) { return Err(GovernorError::UnknownFleet); }
        env.executable_refs().extend_ttl(&tag, threshold, extend_to);
        env.storage().instance().extend_ttl(threshold, extend_to);
        TtlExtended { tag, extend_to }.publish(&env); Ok(())
    }
    pub fn nonce(env: Env) -> u64 { Self::epoch(&env) } // epoch; per-scope via nonce_for
    pub fn epoch_view(env: Env) -> u64 { Self::epoch(&env) }
    pub fn nonce_for(env: Env, scope: String) -> u64 { Self::scope_nonce(&env, &scope.to_bytes()) }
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
        if signers.len() > MAX_SIGNERS || threshold < MIN_THRESHOLD || threshold >= signers.len() {
            return Err(GovernorError::InvalidQuorum);
        }
        for i in 0..signers.len() { for j in (i+1)..signers.len() {
            if signers.get(i).unwrap() == signers.get(j).unwrap() { return Err(GovernorError::InvalidQuorum); }
        }}
        Ok(())
    }
    fn scope(env: &Env, prefix: &str, tag: &String) -> Bytes {
        let mut b = Bytes::from_slice(env, prefix.as_bytes()); b.append(&tag.to_bytes()); b
    }
    fn epoch(env: &Env) -> u64 { env.storage().instance().get(&DataKey::Nonce).unwrap() }
    fn bump_epoch(env: &Env) { let n = Self::epoch(env) + 1; env.storage().instance().set(&DataKey::Nonce, &n); }
    fn scope_nonce(env: &Env, scope: &Bytes) -> u64 {
        let m: Map<Bytes, u64> = env.storage().instance().get(&DataKey::Nonces).unwrap();
        m.get(scope.clone()).unwrap_or(0)
    }
    fn check_nonce(env: &Env, scope: &Bytes, nonce: u64) -> Result<(), GovernorError> {
        if nonce != Self::scope_nonce(env, scope) { return Err(GovernorError::BadNonce); } Ok(())
    }
    fn bump_nonce(env: &Env, scope: &Bytes) -> u64 {
        let next = Self::scope_nonce(env, scope) + 1;
        let mut m: Map<Bytes, u64> = env.storage().instance().get(&DataKey::Nonces).unwrap();
        m.set(scope.clone(), next); env.storage().instance().set(&DataKey::Nonces, &m); next
    }
    fn check_expiry(env: &Env, expiry_ledger: u32) -> Result<(), GovernorError> {
        let seq = env.ledger().sequence();
        if expiry_ledger < seq { return Err(GovernorError::ExpiredApproval); }
        if expiry_ledger > seq.saturating_add(MAX_EXPIRY_WINDOW) { return Err(GovernorError::ExpiryTooFar); }
        Ok(())
    }
    fn verify_quorum(env: &Env, payload: &Bytes, context: &[u8], approvals: &Vec<Approval>) -> Result<(), GovernorError> {
        let signers: Vec<BytesN<PUBLIC_KEY_LEN>> = env.storage().instance().get(&DataKey::Signers).unwrap();
        let threshold: u32 = env.storage().instance().get(&DataKey::Threshold).unwrap();
        if approvals.len() != threshold { return Err(GovernorError::InsufficientApprovals); }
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
        if bytes.is_empty() || bytes.len() > 64 || bytes.get(0).unwrap() == b'-' { return Err(GovernorError::InvalidTag); }
        for i in 0..bytes.len() { let c = bytes.get(i).unwrap();
            if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') { return Err(GovernorError::InvalidTag); } } Ok(())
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
    p.append(&env.current_contract_address().to_string().to_bytes());
    p.append(&Bytes::from_slice(env, b":"));
    p.append(&Bytes::from_slice(env, &env.ledger().network_id().to_array())); p
}
pub fn init_payload(env: &Env, admin: &Address, signers: &Vec<BytesN<PUBLIC_KEY_LEN>>, threshold: u32) -> Bytes {
    let mut p = Bytes::from_slice(env, b"testudo-init-v2:");
    p.append(&env.current_contract_address().to_string().to_bytes()); p.append(&Bytes::from_slice(env, b":"));
    p.append(&admin.to_string().to_bytes()); p.append(&Bytes::from_slice(env, b":"));
    p.append(&Bytes::from_slice(env, &env.ledger().network_id().to_array()));
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &threshold.to_be_bytes()));
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &signers.len().to_be_bytes()));
    for i in 0..signers.len() { p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &signers.get(i).unwrap().to_array())); }
    p
}
pub fn cancel_payload(env: &Env, scope: &String, epoch: u64, nonce: u64, expiry_ledger: u32) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-cancel-v1:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&scope.to_bytes());
    append_nonce(env, &mut p, epoch, nonce, expiry_ledger); p
}
fn append_nonce(env: &Env, p: &mut Bytes, epoch: u64, nonce: u64, expiry_ledger: u32) {
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &epoch.to_be_bytes()));
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &nonce.to_be_bytes()));
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &expiry_ledger.to_be_bytes()));
}
pub fn upgrade_payload(env: &Env, tag: &String, new_wasm: &BytesN<32>, epoch: u64, nonce: u64, expiry_ledger: u32) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-upgrade-v2:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&tag.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &new_wasm.to_array()));
    append_nonce(env, &mut p, epoch, nonce, expiry_ledger); p
}
pub fn create_payload(env: &Env, tag: &String, initial_wasm: &BytesN<32>, epoch: u64, nonce: u64, expiry_ledger: u32) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-create-fleet-v2:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&tag.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &initial_wasm.to_array()));
    append_nonce(env, &mut p, epoch, nonce, expiry_ledger); p
}
pub fn rotate_payload(env: &Env, new_signers: &Vec<BytesN<PUBLIC_KEY_LEN>>, new_threshold: u32, epoch: u64, nonce: u64, expiry_ledger: u32) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-rotate-signers-v3:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &new_threshold.to_be_bytes()));
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &new_signers.len().to_be_bytes()));
    for i in 0..new_signers.len() {
        p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &new_signers.get(i).unwrap().to_array()));
    }
    append_nonce(env, &mut p, epoch, nonce, expiry_ledger); p
}
pub fn template_payload(env: &Env, name: &String, wasm: &BytesN<32>, epoch: u64, nonce: u64, expiry_ledger: u32) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-register-template-v2:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&name.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &wasm.to_array()));
    append_nonce(env, &mut p, epoch, nonce, expiry_ledger); p
}
pub fn from_template_payload(env: &Env, tag: &String, template: &String, wasm: &BytesN<32>, epoch: u64, nonce: u64, expiry_ledger: u32) -> Bytes {
    let mut p = payload_prefix(env, b"testudo-create-from-template-v2:");
    p.append(&Bytes::from_slice(env, b":")); p.append(&tag.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&template.to_bytes());
    p.append(&Bytes::from_slice(env, b":")); p.append(&Bytes::from_slice(env, &wasm.to_array()));
    append_nonce(env, &mut p, epoch, nonce, expiry_ledger); p
}
mod test;
mod ttl_test;
