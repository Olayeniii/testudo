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
        .try_rotate_key(&pubkey_bytes(&env, &attacker), &1, &sig, &sig)
        .is_err());
    assert_eq!(client.nonce(), 1);
    // Original key still works afterwards.
    let sig = sign_rotate(&env, &client, &signer, &new_signer, 1);
    let counter = sign_rotate(&env, &client, &new_signer, &new_signer, 1);
    assert_eq!(client.rotate_key(&pubkey_bytes(&env, &new_signer), &1, &sig, &counter), 2);
}

#[test]
fn rotate_key_then_old_key_rejected_new_key_works() {
    let env = Env::default();
    let signer = keypair(7);
    let new_signer = keypair(11);
    let (client, wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    let hash_before = client.pq_pubkey_sha256();

    let sig = sign_rotate(&env, &client, &signer, &new_signer, 1);
    let counter = sign_rotate(&env, &client, &new_signer, &new_signer, 1);
    assert_eq!(client.rotate_key(&pubkey_bytes(&env, &new_signer), &1, &sig, &counter), 2);
    assert_ne!(client.pq_pubkey_sha256(), hash_before);

    // Replay of the rotation approval fails on nonce.
    assert_eq!(
        client.try_rotate_key(&pubkey_bytes(&env, &new_signer), &1, &sig, &counter),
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
    let counter = sign_rotate(&env, &client, &new_signer, &new_signer, 1);
    assert!(client
        .try_rotate_key(&pubkey_bytes(&env, &new_signer), &1, &sig, &counter)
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

// ---- stress / attack lane (2026-12-23) ----
#[test]
fn stress_cross_action_all_pairs_rejected() {
    let env = Env::default(); let signer = keypair(7); let new_signer = keypair(11);
    let (client, wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    // create-approval -> upgrade
    let sig = sign_create(&env,&client,&signer,"vaults",&wasm_v2,1);
    assert!(client.try_upgrade(&s(&env,"vaults"),&wasm_v2,&1,&sig).is_err());
    // upgrade-approval -> create (new tag)
    let sig = sign_upgrade(&env,&client,&signer,"other",&wasm_v1,1);
    assert!(client.try_create_fleet(&s(&env,"other"),&wasm_v1,&1,&sig).is_err());
    // rotate-approval -> upgrade
    let sig = sign_rotate(&env,&client,&signer,&new_signer,1);
    assert!(client.try_upgrade(&s(&env,"vaults"),&wasm_v2,&1,&sig).is_err());
    // create-approval -> rotate
    let sig = sign_create(&env,&client,&signer,"vaults",&wasm_v2,1);
    let counter = sign_rotate(&env,&client,&new_signer,&new_signer,1);
    assert!(client.try_rotate_key(&pubkey_bytes(&env,&new_signer),&1,&sig,&counter).is_err());
    assert_eq!(client.nonce(),1);
    assert_eq!(client.current_wasm(&s(&env,"vaults")),Some(wasm_v1));
}
#[test]
fn stress_nonce_griefing_failed_attempts_do_not_burn() {
    let env = Env::default(); let signer = keypair(7); let attacker = keypair(9);
    let (client, _v1, wasm_v2) = setup_with_fleet(&env, &signer);
    for _ in 0..5 {
        let sig = sign_upgrade(&env,&client,&attacker,"vaults",&wasm_v2,1);
        assert!(client.try_upgrade(&s(&env,"vaults"),&wasm_v2,&1,&sig).is_err());
        let garbage = BytesN::<SIGNATURE_LEN>::from_array(&env,&[0xffu8;SIGNATURE_LEN]);
        assert!(client.try_upgrade(&s(&env,"vaults"),&wasm_v2,&1,&garbage).is_err());
        // duplicate + unknown also must not burn
        let sig = sign_create(&env,&client,&signer,"vaults",&wasm_v2,1);
        assert!(client.try_create_fleet(&s(&env,"vaults"),&wasm_v2,&1,&sig).is_err());
        let sig = sign_upgrade(&env,&client,&signer,"ghost",&wasm_v2,1);
        assert!(client.try_upgrade(&s(&env,"ghost"),&wasm_v2,&1,&sig).is_err());
        assert_eq!(client.nonce(),1);
    }
    // legitimate approval at same nonce still lands
    let sig = sign_upgrade(&env,&client,&signer,"vaults",&wasm_v2,1);
    assert_eq!(client.upgrade(&s(&env,"vaults"),&wasm_v2,&1,&sig),2);
}
#[test]
fn stress_bitflipped_signature_rejected() {
    let env = Env::default(); let signer = keypair(7);
    let (client, wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    let sig = sign_upgrade(&env,&client,&signer,"vaults",&wasm_v2,1);
    let mut arr = sig.to_array(); arr[100] ^= 1;
    let bad = BytesN::<SIGNATURE_LEN>::from_array(&env,&arr);
    assert!(client.try_upgrade(&s(&env,"vaults"),&wasm_v2,&1,&bad).is_err());
    let mut arr = sig.to_array(); arr[SIGNATURE_LEN-1] ^= 0x80;
    let bad = BytesN::<SIGNATURE_LEN>::from_array(&env,&arr);
    assert!(client.try_upgrade(&s(&env,"vaults"),&wasm_v2,&1,&bad).is_err());
    assert_eq!(client.nonce(),1);
    assert_eq!(client.current_wasm(&s(&env,"vaults")),Some(wasm_v1));
}
#[test]
fn stress_wasm_hash_swap_rejected() {
    // valid approval for v2 presented to install v1 (hash binding)
    let env = Env::default(); let signer = keypair(7);
    let (client, wasm_v1, wasm_v2) = setup_with_fleet(&env, &signer);
    let sig = sign_upgrade(&env,&client,&signer,"vaults",&wasm_v2,1);
    assert!(client.try_upgrade(&s(&env,"vaults"),&wasm_v1,&1,&sig).is_err());
    assert_eq!(client.nonce(),1);
}
#[test]
fn stress_upgrade_to_nonexistent_wasm() {
    let env = Env::default(); let signer = keypair(7);
    let (client, wasm_v1, _v2) = setup_with_fleet(&env, &signer);
    let fake = BytesN::<32>::from_array(&env,&[42u8;32]);
    let sig = sign_upgrade(&env,&client,&signer,"vaults",&fake,1);
    let res = client.try_upgrade(&s(&env,"vaults"),&fake,&1,&sig);
    std::println!("nonexistent-wasm upgrade result: {:?}", res);
    // Document actual host behavior; assert state consistency either way
    if res.is_ok() { assert_eq!(client.current_wasm(&s(&env,"vaults")),Some(fake)); }
    else { assert_eq!(client.current_wasm(&s(&env,"vaults")),Some(wasm_v1)); assert_eq!(client.nonce(),1); }
}
#[test]
fn stress_create_with_nonexistent_wasm() {
    let env = Env::default(); let signer = keypair(7);
    let (client, _v1, _v2) = setup(&env, &signer);
    let fake = BytesN::<32>::from_array(&env,&[43u8;32]);
    let sig = sign_create(&env,&client,&signer,"vaults",&fake,0);
    let res = client.try_create_fleet(&s(&env,"vaults"),&fake,&0,&sig);
    std::println!("nonexistent-wasm create result: {:?}", res);
    if res.is_err() { assert_eq!(client.nonce(),0); assert_eq!(client.current_wasm(&s(&env,"vaults")),None); }
}
#[test]
fn stress_deploy_fleet_without_admin_auth_rejected() {
    let env = Env::default(); let signer = keypair(7);
    let (client, _v1, _v2) = setup_with_fleet(&env, &signer);
    // No mock_all_auths: admin.require_auth must fail for unauthenticated caller
    let salt = BytesN::<32>::from_array(&env,&[1u8;32]);
    assert!(client.try_deploy_fleet(&s(&env,"vaults"),&salt,&s(&env,"x"),&0).is_err());
}
#[test]
fn stress_empty_and_colon_tag() {
    let env = Env::default(); let signer = keypair(7);
    let (client, wasm_v1, _v2) = setup(&env, &signer);
    for tag in ["", "a:b", "vaults:evil"] {
        let sig = sign_create(&env,&client,&signer,tag,&wasm_v1,0);
        assert_eq!(client.try_create_fleet(&s(&env,tag),&wasm_v1,&0,&sig),
                   Err(Ok(GovernorError::InvalidTag)));
    }
    assert_eq!(client.nonce(),0);
}
#[test]
fn stress_rotate_to_garbage_pubkey_bricks() {
    // Current key signs rotation to all-zero pubkey: does contract accept?
    let env = Env::default(); let signer = keypair(7);
    let (client, _v1, wasm_v2) = setup_with_fleet(&env, &signer);
    // sign rotate payload manually for garbage key
    let garbage = BytesN::<PUBLIC_KEY_LEN>::from_array(&env,&[0u8;PUBLIC_KEY_LEN]);
    let mut payload = std::vec::Vec::new();
    payload.extend_from_slice(b"testudo-rotate-key-v1:");
    payload.extend_from_slice(&addr_bytes(&client));
    payload.push(b':'); payload.extend_from_slice(&[0u8;PUBLIC_KEY_LEN]);
    payload.push(b':'); payload.extend_from_slice(&1u64.to_be_bytes());
    let sig = sign(&env,&signer,&payload,ROTATE_CONTEXT);
    let res = client.try_rotate_key(&garbage,&1,&sig,&sig);
    std::println!("rotate-to-garbage: {:?}", res);
    // Proof-of-possession fix: garbage key cannot countersign, so
    // rotation is rejected and governor is NOT bricked.
    assert!(res.is_err());
    assert_eq!(client.nonce(),1);
    let sig2 = sign_upgrade(&env,&client,&signer,"vaults",&wasm_v2,1);
    assert_eq!(client.upgrade(&s(&env,"vaults"),&wasm_v2,&1,&sig2),2);
}
