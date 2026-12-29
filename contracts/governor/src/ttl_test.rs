#![cfg(test)]
extern crate std;
// TTL expiry lane: advancing ledger sequence past live_until in the
// Soroban test env. Separate module so it does not collide with
// test.rs edits; wire with `mod ttl_test;` next to `mod test;`.
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use soroban_sdk::testutils::{Address as _, Ledger as _, storage::Instance as _};
use soroban_sdk::{Address, BytesN, Env, String, Vec};
use crate::{Approval, Governor, GovernorClient, CREATE_CONTEXT, INIT_CONTEXT, PUBLIC_KEY_LEN};

fn kp(seed: u8) -> ExpandedSigningKey<MlDsa65> { ExpandedSigningKey::from_seed(&[seed; 32].into()) }
fn pk(env: &Env, s: &ExpandedSigningKey<MlDsa65>) -> BytesN<PUBLIC_KEY_LEN> {
    BytesN::from_array(env, &s.verifying_key().encode().into())
}
fn setup<'a>(env: &'a Env) -> (GovernorClient<'a>, BytesN<32>) {
    let fixture = include_bytes!("../fixtures/contract.wasm");
    let v1 = env.deployer().upload_contract_wasm(soroban_sdk::Bytes::from_slice(env, fixture));
    let mut signers = Vec::new(env);
    for seed in [7u8, 11, 13] { signers.push_back(pk(env, &kp(seed))); }
    let admin=Address::generate(env);let gov=Address::generate(env);
    let mut init=std::vec::Vec::new();init.extend_from_slice(b"testudo-init-v2:");
    {let b=gov.to_string().to_bytes();let mut v=std::vec![0u8;b.len() as usize];b.copy_into_slice(&mut v);init.extend_from_slice(&v);}
    init.push(b':');{let b=admin.to_string().to_bytes();let mut v=std::vec![0u8;b.len() as usize];b.copy_into_slice(&mut v);init.extend_from_slice(&v);}
    init.push(b':');init.extend_from_slice(&[0u8;32]);
    init.push(b':');init.extend_from_slice(&2u32.to_be_bytes());init.push(b':');init.extend_from_slice(&3u32.to_be_bytes());
    for x in [7u8,11,13]{init.push(b':');init.extend_from_slice(&kp(x).verifying_key().encode());}
    let mut counters=Vec::new(env);
    for (i,x) in [(0u32,7u8),(1,11),(2,13)]{let sg=kp(x).sign_deterministic(&init,INIT_CONTEXT).unwrap().encode();
      counters.push_back(Approval{signer_index:i,signature:BytesN::from_array(env,&sg.into())});}
    env.register_at(&gov, Governor, (admin, signers, 2u32, counters)); let id = gov;
    let c = GovernorClient::new(env, &id);
    // create_fleet "vaults" at nonce 0 with 2-of-3 quorum
    let addr = c.address.to_string().to_bytes();
    let mut addr_v = std::vec![0u8; addr.len() as usize];
    addr.copy_into_slice(&mut addr_v);
    let mut p = std::vec::Vec::new();
    p.extend_from_slice(b"testudo-create-fleet-v2:");
    p.extend_from_slice(&addr_v); p.push(b':'); p.extend_from_slice(&[0u8;32]);
    p.push(b':'); p.extend_from_slice(b"vaults");
    p.push(b':'); p.extend_from_slice(&v1.to_array());
    p.push(b':'); p.extend_from_slice(&0u64.to_be_bytes());
    p.push(b':'); p.extend_from_slice(&0u64.to_be_bytes());
    p.push(b':'); p.extend_from_slice(&1000u32.to_be_bytes());
    let mut approvals = Vec::new(env);
    for (i, seed) in [(0u32, 7u8), (1, 11)] {
        let sig = kp(seed).sign_deterministic(&p, CREATE_CONTEXT).unwrap().encode();
        approvals.push_back(Approval { signer_index: i, signature: BytesN::from_array(env, &sig.into()) });
    }
    assert_eq!(c.create_fleet(&String::from_str(env, "vaults"), &v1, &0, &1000, &approvals), 1);
    (c, v1)
}
fn instance_ttl(env: &Env, c: &GovernorClient) -> u32 {
    env.as_contract(&c.address, || env.storage().instance().get_ttl())
}

#[test]
fn ttl_extend_increases_live_until() {
    let env = Env::default();
    let (c, _v1) = setup(&env);
    let before = instance_ttl(&env, &c);
    std::println!("instance ttl before extend: {before} (seq {})", env.ledger().sequence());
    c.extend_ttl(&String::from_str(&env, "vaults"), &600_000, &600_000);
    let after = instance_ttl(&env, &c);
    std::println!("instance ttl after extend: {after}");
    assert!(after > before, "extend_ttl must raise live_until");
    assert!(after >= 599_000);
}

#[test]
fn ttl_extend_before_expiry_survives_original_deadline() {
    let env = Env::default();
    let (c, v1) = setup(&env);
    let original_ttl = instance_ttl(&env, &c);
    c.extend_ttl(&String::from_str(&env, "vaults"), &600_000, &600_000);
    // jump past where the entry would have expired unextended
    env.ledger().set_sequence_number(env.ledger().sequence() + original_ttl + 100);
    assert_eq!(c.nonce(), 0);
    assert_eq!(c.current_wasm(&String::from_str(&env, "vaults")), Some(v1));
}

#[test]
fn ttl_expiry_archival_not_simulated_by_test_host() {
    // Honest limitation, proven here: advancing sequence past
    // live_until does NOT archive entries in the Soroban test host --
    // archival is a network ledger-state process, and restore is a
    // RestoreFootprint operation, neither of which the unit env
    // performs. So expiry/archival/restore cannot be unit-proven;
    // what CAN be proven is extend-before-expiry (above) and live
    // permissionless extension (scripts/ttl-check.mjs). On-chain, an
    // archived governor/fleet entry must be restored (anyone may pay
    // RestoreFootprint) before calls succeed again; state is not
    // lost, but the fleet is frozen until restored + extended.
    let env = Env::default();
    let (c, v1) = setup(&env);
    let ttl = instance_ttl(&env, &c);
    env.ledger().set_sequence_number(env.ledger().sequence() + ttl + 1);
    // Test host still answers -- this is the limitation, asserted so
    // nobody mistakes these unit tests for archival coverage.
    assert_eq!(c.nonce(), 0);
    assert_eq!(c.current_wasm(&String::from_str(&env, "vaults")), Some(v1));
    std::println!("get_ttl after advancing past live_until: {} (seq {})",
        instance_ttl(&env, &c), env.ledger().sequence());
}
