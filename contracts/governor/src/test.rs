#![cfg(test)]
extern crate std;

use ml_dsa::{ExpandedSigningKey, MlDsa65};
use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String};

use crate::{
    Governor, GovernorClient, GovernorError, CREATE_CONTEXT, PUBLIC_KEY_LEN, ROTATE_CONTEXT,
    SIGNATURE_LEN, UPGRADE_CONTEXT,
};

fn keypair(seed: u8) -> ExpandedSigningKey<MlDsa65> {
    ExpandedSigningKey::from_seed(&[seed; 32].into())
}

fn pubkey_bytes(env: &Env, signer: &ExpandedSigningKey<MlDsa65>) -> BytesN<PUBLIC_KEY_LEN> {
    BytesN::<PUBLIC_KEY_LEN>::from_array(env, &signer.verifying_key().encode().into())
}

/// Register a governor and upload two distinct real Wasm blobs
/// (fixture, and fixture + trailing custom section is not valid, so
/// reuse the same blob under a second upload returns the same hash;
/// instead upload the governor's own test Wasm bytes via include of
/// the fixture only — for flip tests the hash value just needs to be
/// an uploaded Wasm, so v1/v2 distinction is faked by using the
/// fixture hash and a second hash obtained from uploading the same
/// bytes is identical. To get two hashes we upload fixture and rely
/// on `upload_contract_wasm` of different bytes: the fixture with an
/// appended valid custom section.)
fn setup<'a>(
    env: &'a Env,
    signer: &ExpandedSigningKey<MlDsa65>,
) -> (GovernorClient<'a>, BytesN<32>, BytesN<32>) {
    let admin = Address::generate(env);
    let fixture = include_bytes!("../fixtures/contract.wasm");
    let wasm_v1 = env
        .deployer()
        .upload_contract_wasm(soroban_sdk::Bytes::from_slice(env, fixture));
    // Append a Wasm custom section (id 0, name "v2") -> different
    // bytes, still a valid module, different hash.
    let mut v2 = std::vec::Vec::from(fixture.as_slice());
    v2.extend_from_slice(&[0x00, 0x03, 0x02, b'v', b'2']);
    let wasm_v2 = env
        .deployer()
        .upload_contract_wasm(soroban_sdk::Bytes::from_slice(env, &v2));
    assert_ne!(wasm_v1, wasm_v2);
    let id = env.register(Governor, (admin, pubkey_bytes(env, signer)));
    (GovernorClient::new(env, &id), wasm_v1, wasm_v2)
}

fn addr_bytes(client: &GovernorClient) -> std::vec::Vec<u8> {
    let b = client.address.to_string().to_bytes();
    let mut v = std::vec![0u8; b.len() as usize];
    b.copy_into_slice(&mut v);
    v
}

fn sign(
    env: &Env,
    signer: &ExpandedSigningKey<MlDsa65>,
    payload: &[u8],
    context: &[u8],
) -> BytesN<SIGNATURE_LEN> {
    let signature = signer.sign_deterministic(payload, context).unwrap();
    BytesN::<SIGNATURE_LEN>::from_array(env, &signature.encode().into())
}

fn sign_tag_wasm(
    env: &Env,
    client: &GovernorClient,
    signer: &ExpandedSigningKey<MlDsa65>,
    domain: &[u8],
    context: &[u8],
    tag: &str,
    wasm: &BytesN<32>,
    nonce: u64,
) -> BytesN<SIGNATURE_LEN> {
    let mut payload = std::vec::Vec::new();
    payload.extend_from_slice(domain);
    payload.extend_from_slice(&addr_bytes(client));
    payload.push(b':');
    payload.extend_from_slice(tag.as_bytes());
    payload.push(b':');
    payload.extend_from_slice(&wasm.to_array());
    payload.push(b':');
    payload.extend_from_slice(&nonce.to_be_bytes());
    sign(env, signer, &payload, context)
}

fn sign_create(
    env: &Env,
    client: &GovernorClient,
    signer: &ExpandedSigningKey<MlDsa65>,
    tag: &str,
    wasm: &BytesN<32>,
    nonce: u64,
) -> BytesN<SIGNATURE_LEN> {
    sign_tag_wasm(
        env,
        client,
        signer,
        b"testudo-create-fleet-v1:",
        CREATE_CONTEXT,
        tag,
        wasm,
        nonce,
    )
}

fn sign_upgrade(
    env: &Env,
    client: &GovernorClient,
    signer: &ExpandedSigningKey<MlDsa65>,
    tag: &str,
    wasm: &BytesN<32>,
    nonce: u64,
) -> BytesN<SIGNATURE_LEN> {
    sign_tag_wasm(
        env,
        client,
        signer,
        b"testudo-upgrade-v1:",
        UPGRADE_CONTEXT,
        tag,
        wasm,
        nonce,
    )
}

fn sign_rotate(
    env: &Env,
    client: &GovernorClient,
    signer: &ExpandedSigningKey<MlDsa65>,
    new_signer: &ExpandedSigningKey<MlDsa65>,
    nonce: u64,
) -> BytesN<SIGNATURE_LEN> {
    let mut payload = std::vec::Vec::new();
    payload.extend_from_slice(b"testudo-rotate-key-v1:");
    payload.extend_from_slice(&addr_bytes(client));
    payload.push(b':');
    payload.extend_from_slice(&new_signer.verifying_key().encode());
    payload.push(b':');
    payload.extend_from_slice(&nonce.to_be_bytes());
    sign(env, signer, &payload, ROTATE_CONTEXT)
}

fn s(env: &Env, v: &str) -> String {
    String::from_str(env, v)
}

/// Governor with fleet "vaults" created at nonce 0 -> next nonce 1.
fn setup_with_fleet<'a>(
    env: &'a Env,
    signer: &ExpandedSigningKey<MlDsa65>,
) -> (GovernorClient<'a>, BytesN<32>, BytesN<32>) {
    let (client, wasm_v1, wasm_v2) = setup(env, signer);
    let sig = sign_create(env, &client, signer, "vaults", &wasm_v1, 0);
    assert_eq!(client.create_fleet(&s(env, "vaults"), &wasm_v1, &0, &sig), 1);
    (client, wasm_v1, wasm_v2)
}

#[test]
fn create_fleet_wrong_key_rejected() {
    let env = Env::default();
    let signer = keypair(7);
    let attacker = keypair(9);
    let (client, wasm_v1, _) = setup(&env, &signer);
    let sig = sign_create(&env, &client, &attacker, "vaults", &wasm_v1, 0);
    assert!(client
        .try_create_fleet(&s(&env, "vaults"), &wasm_v1, &0, &sig)
        .is_err());
    assert_eq!(client.nonce(), 0);
    assert_eq!(client.current_wasm(&s(&env, "vaults")), None);
}

#[test]
fn create_fleet_duplicate_rejected() {
    let env = Env::default();
    let signer = keypair(7);
    let (client, wasm_v1, _) = setup_with_fleet(&env, &signer);
    let sig = sign_create(&env, &client, &signer, "vaults", &wasm_v1, 1);
    assert_eq!(
        client.try_create_fleet(&s(&env, "vaults"), &wasm_v1, &1, &sig),
        Err(Ok(GovernorError::FleetExists))
    );
    assert_eq!(client.nonce(), 1);
}

#[test]
fn upgrade_invalid_signature_rejected() {
    let env = Env::default();
    let signer = keypair(7);
    let attacker = keypair(9);
    let (client, wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    let sig = sign_upgrade(&env, &client, &attacker, "vaults", &wasm_v2, 1);
    assert!(client
        .try_upgrade(&s(&env, "vaults"), &wasm_v2, &1, &sig)
        .is_err());
    assert_eq!(client.nonce(), 1);
    assert_eq!(client.current_wasm(&s(&env, "vaults")), Some(wasm_v1));
}

#[test]
fn upgrade_garbage_signature_rejected() {
    let env = Env::default();
    let signer = keypair(7);
    let (client, _wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    let sig = BytesN::<SIGNATURE_LEN>::from_array(&env, &[0u8; SIGNATURE_LEN]);
    assert!(client
        .try_upgrade(&s(&env, "vaults"), &wasm_v2, &1, &sig)
        .is_err());
    assert_eq!(client.nonce(), 1);
}

#[test]
fn upgrade_stale_nonce_rejected() {
    let env = Env::default();
    let signer = keypair(7);
    let (client, _wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    let sig = sign_upgrade(&env, &client, &signer, "vaults", &wasm_v2, 5);
    assert_eq!(
        client.try_upgrade(&s(&env, "vaults"), &wasm_v2, &5, &sig),
        Err(Ok(GovernorError::BadNonce))
    );
}

#[test]
fn upgrade_unknown_fleet_rejected() {
    let env = Env::default();
    let signer = keypair(7);
    let (client, _wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    // Even a validly signed approval cannot conjure a fleet.
    let sig = sign_upgrade(&env, &client, &signer, "ghost", &wasm_v2, 1);
    assert_eq!(
        client.try_upgrade(&s(&env, "ghost"), &wasm_v2, &1, &sig),
        Err(Ok(GovernorError::UnknownFleet))
    );
    assert_eq!(client.nonce(), 1);
}

#[test]
fn valid_upgrade_flips_only_that_fleet() {
    let env = Env::default();
    let signer = keypair(7);
    let (client, wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    // Second fleet under the same governor.
    let sig = sign_create(&env, &client, &signer, "payments", &wasm_v1, 1);
    assert_eq!(client.create_fleet(&s(&env, "payments"), &wasm_v1, &1, &sig), 2);
    assert_eq!(client.fleets().len(), 2);

    // Flip vaults only.
    let sig = sign_upgrade(&env, &client, &signer, "vaults", &wasm_v2, 2);
    assert_eq!(client.upgrade(&s(&env, "vaults"), &wasm_v2, &2, &sig), 3);
    assert_eq!(client.current_wasm(&s(&env, "vaults")), Some(wasm_v2.clone()));
    // Cross-fleet isolation: payments untouched.
    assert_eq!(client.current_wasm(&s(&env, "payments")), Some(wasm_v1));

    // Replay of the same approval fails on nonce.
    assert_eq!(
        client.try_upgrade(&s(&env, "vaults"), &wasm_v2, &2, &sig),
        Err(Ok(GovernorError::BadNonce))
    );
}

#[test]
fn upgrade_approval_cannot_be_reused_for_other_tag() {
    let env = Env::default();
    let signer = keypair(7);
    let (client, wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    let sig = sign_create(&env, &client, &signer, "payments", &wasm_v1, 1);
    client.create_fleet(&s(&env, "payments"), &wasm_v1, &1, &sig);
    // Approval signed for "vaults" presented against "payments".
    let sig = sign_upgrade(&env, &client, &signer, "vaults", &wasm_v2, 2);
    assert!(client
        .try_upgrade(&s(&env, "payments"), &wasm_v2, &2, &sig)
        .is_err());
    assert_eq!(client.current_wasm(&s(&env, "payments")), Some(wasm_v1));
    assert_eq!(client.nonce(), 2);
}

#[test]
fn rotate_key_wrong_key_rejected() {
    let env = Env::default();
    let signer = keypair(7);
    let attacker = keypair(9);
    let new_signer = keypair(11);
    let (client, _wasm_v1, _wasm_v2) = setup_with_fleet(&env, &signer);
    // Attacker tries to rotate to a key they control, signing with
    // their own key instead of the current approval key.
    let sig = sign_rotate(&env, &client, &attacker, &attacker, 1);
    assert!(client
        .try_rotate_key(&pubkey_bytes(&env, &attacker), &1, &sig)
        .is_err());
    assert_eq!(client.nonce(), 1);
    // Original key still works afterwards.
    let sig = sign_rotate(&env, &client, &signer, &new_signer, 1);
    assert_eq!(client.rotate_key(&pubkey_bytes(&env, &new_signer), &1, &sig), 2);
}

#[test]
fn rotate_key_then_old_key_rejected_new_key_works() {
    let env = Env::default();
    let signer = keypair(7);
    let new_signer = keypair(11);
    let (client, wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    let hash_before = client.pq_pubkey_sha256();

    let sig = sign_rotate(&env, &client, &signer, &new_signer, 1);
    assert_eq!(client.rotate_key(&pubkey_bytes(&env, &new_signer), &1, &sig), 2);
    assert_ne!(client.pq_pubkey_sha256(), hash_before);

    // Replay of the rotation approval fails on nonce.
    assert_eq!(
        client.try_rotate_key(&pubkey_bytes(&env, &new_signer), &1, &sig),
        Err(Ok(GovernorError::BadNonce))
    );

    // Old key can no longer upgrade.
    let old_sig = sign_upgrade(&env, &client, &signer, "vaults", &wasm_v2, 2);
    assert!(client
        .try_upgrade(&s(&env, "vaults"), &wasm_v2, &2, &old_sig)
        .is_err());
    assert_eq!(client.current_wasm(&s(&env, "vaults")), Some(wasm_v1));
    assert_eq!(client.nonce(), 2);

    // New key can.
    let new_sig = sign_upgrade(&env, &client, &new_signer, "vaults", &wasm_v2, 2);
    assert_eq!(client.upgrade(&s(&env, "vaults"), &wasm_v2, &2, &new_sig), 3);
    assert_eq!(client.current_wasm(&s(&env, "vaults")), Some(wasm_v2));
}

#[test]
fn upgrade_approval_cannot_rotate_key() {
    let env = Env::default();
    let signer = keypair(7);
    let new_signer = keypair(11);
    let (client, _wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    // Cross-action reuse: an upgrade approval is not a rotation
    // approval (domain separation).
    let sig = sign_upgrade(&env, &client, &signer, "vaults", &wasm_v2, 1);
    assert!(client
        .try_rotate_key(&pubkey_bytes(&env, &new_signer), &1, &sig)
        .is_err());
    assert_eq!(client.nonce(), 1);
}

#[test]
fn extend_ttl_known_and_unknown_fleet() {
    let env = Env::default();
    let signer = keypair(7);
    let (client, _wasm_v1, _wasm_v2) = setup_with_fleet(&env, &signer);
    // Permissionless: no auth mocked, still succeeds for a real fleet.
    client.extend_ttl(&s(&env, "vaults"), &100_000, &500_000);
    assert_eq!(
        client.try_extend_ttl(&s(&env, "ghost"), &100_000, &500_000),
        Err(Ok(GovernorError::UnknownFleet))
    );
}
