#![cfg(test)]
extern crate std;
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String, Vec};
use crate::{Approval, Governor, GovernorClient, GovernorError, CREATE_CONTEXT, FROM_TEMPLATE_CONTEXT, INIT_CONTEXT, PUBLIC_KEY_LEN, ROTATE_CONTEXT, SIGNATURE_LEN, TEMPLATE_CONTEXT, UPGRADE_CONTEXT};
// Signer set seeds [7,11,13], threshold 2. Rotated set [21,23,29].
fn kp(seed: u8) -> ExpandedSigningKey<MlDsa65> { ExpandedSigningKey::from_seed(&[seed;32].into()) }
fn pk(env:&Env,s:&ExpandedSigningKey<MlDsa65>)->BytesN<PUBLIC_KEY_LEN>{BytesN::from_array(env,&s.verifying_key().encode().into())}
fn pks(env:&Env,seeds:&[u8])->Vec<BytesN<PUBLIC_KEY_LEN>>{let mut v=Vec::new(env);for &x in seeds{v.push_back(pk(env,&kp(x)));}v}
fn setup<'a>(env:&'a Env)->(GovernorClient<'a>,BytesN<32>,BytesN<32>){
 let fixture=include_bytes!("../fixtures/contract.wasm");
 let v1=env.deployer().upload_contract_wasm(soroban_sdk::Bytes::from_slice(env,fixture));
 let mut b=std::vec::Vec::from(fixture.as_slice()); b.extend_from_slice(&[0,3,2,b'v',b'2']);
 let v2=env.deployer().upload_contract_wasm(soroban_sdk::Bytes::from_slice(env,&b));
 let admin=Address::generate(env);let gov=Address::generate(env);
 let mut init=std::vec::Vec::new();init.extend_from_slice(b"testudo-init-v2:");
 {let b=gov.to_string().to_bytes();let mut v=std::vec![0u8;b.len() as usize];b.copy_into_slice(&mut v);init.extend_from_slice(&v);}
 init.push(b':');{let b=admin.to_string().to_bytes();let mut v=std::vec![0u8;b.len() as usize];b.copy_into_slice(&mut v);init.extend_from_slice(&v);}
 init.push(b':');init.extend_from_slice(&[0u8;32]);
 init.push(b':');init.extend_from_slice(&2u32.to_be_bytes());init.push(b':');init.extend_from_slice(&3u32.to_be_bytes());
 for x in [7u8,11,13]{init.push(b':');init.extend_from_slice(&kp(x).verifying_key().encode());}
 let counters=ap(env,&[(0,sig(env,&kp(7),&init,INIT_CONTEXT)),(1,sig(env,&kp(11),&init,INIT_CONTEXT)),(2,sig(env,&kp(13),&init,INIT_CONTEXT))]);
 env.register_at(&gov,Governor,(admin,pks(env,&[7,11,13]),2u32,counters));let id=gov;
 (GovernorClient::new(env,&id),v1,v2)}
fn addr(c:&GovernorClient)->std::vec::Vec<u8>{let b=c.address.to_string().to_bytes();let mut v=std::vec![0u8;b.len() as usize];b.copy_into_slice(&mut v);v}
fn sig(env:&Env,s:&ExpandedSigningKey<MlDsa65>,payload:&[u8],ctx:&[u8])->BytesN<SIGNATURE_LEN>{
 BytesN::from_array(env,&s.sign_deterministic(payload,ctx).unwrap().encode().into())}
const EXP:u32=1000;
fn payload(c:&GovernorClient,domain:&[u8],parts:&[&[u8]],nonce:u64)->std::vec::Vec<u8>{payload_e(c,domain,parts,0,nonce,EXP)}
fn payload_e(c:&GovernorClient,domain:&[u8],parts:&[&[u8]],epoch:u64,nonce:u64,exp:u32)->std::vec::Vec<u8>{
 let mut p=std::vec::Vec::new();p.extend_from_slice(domain);p.extend_from_slice(&addr(c));p.push(b':');p.extend_from_slice(&[0u8;32]);
 for part in parts{p.push(b':');p.extend_from_slice(part);}
 p.push(b':');p.extend_from_slice(&epoch.to_be_bytes());
 p.push(b':');p.extend_from_slice(&nonce.to_be_bytes());
 p.push(b':');p.extend_from_slice(&exp.to_be_bytes());p}
fn ap(env:&Env,pairs:&[(u32,BytesN<SIGNATURE_LEN>)])->Vec<Approval>{
 let mut v=Vec::new(env);for (i,s) in pairs{v.push_back(Approval{signer_index:*i,signature:s.clone()});}v}
// quorum approvals: seeds[0] at idx0, seeds[1] at idx1 unless overridden
fn q(env:&Env,c:&GovernorClient,domain:&[u8],ctx:&[u8],parts:&[&[u8]],nonce:u64)->Vec<Approval>{
 let p=payload(c,domain,parts,nonce);
 ap(env,&[(0,sig(env,&kp(7),&p,ctx)),(1,sig(env,&kp(11),&p,ctx))])}
fn q_create(env:&Env,c:&GovernorClient,tag:&str,w:&BytesN<32>,n:u64)->Vec<Approval>{
 q(env,c,b"testudo-create-fleet-v2:",CREATE_CONTEXT,&[tag.as_bytes(),&w.to_array()],n)}
fn q_upgrade(env:&Env,c:&GovernorClient,tag:&str,w:&BytesN<32>,n:u64)->Vec<Approval>{
 q(env,c,b"testudo-upgrade-v2:",UPGRADE_CONTEXT,&[tag.as_bytes(),&w.to_array()],n)}
fn rotate_payload_bytes(c:&GovernorClient,seeds:&[u8],threshold:u32,nonce:u64)->std::vec::Vec<u8>{
 let mut parts:std::vec::Vec<std::vec::Vec<u8>>=std::vec![threshold.to_be_bytes().to_vec(),(seeds.len() as u32).to_be_bytes().to_vec()];
 for &x in seeds{parts.push(kp(x).verifying_key().encode().to_vec());}
 let refs:std::vec::Vec<&[u8]>=parts.iter().map(|x|x.as_slice()).collect();
 payload(c,b"testudo-rotate-signers-v3:",&refs,nonce)}
fn q_rotate(env:&Env,c:&GovernorClient,seeds:&[u8],t:u32,n:u64)->Vec<Approval>{
 let p=rotate_payload_bytes(c,seeds,t,n);
 ap(env,&[(0,sig(env,&kp(7),&p,ROTATE_CONTEXT)),(1,sig(env,&kp(11),&p,ROTATE_CONTEXT))])}
fn counters(env:&Env,c:&GovernorClient,seeds:&[u8],t:u32,n:u64)->Vec<Approval>{
 let p=rotate_payload_bytes(c,seeds,t,n);
 let pairs:std::vec::Vec<(u32,BytesN<SIGNATURE_LEN>)>=seeds.iter().enumerate().map(|(i,&x)|(i as u32,sig(env,&kp(x),&p,ROTATE_CONTEXT))).collect();
 ap(env,&pairs)}
fn s(env:&Env,v:&str)->String{String::from_str(env,v)}
fn with_fleet<'a>(env:&'a Env)->(GovernorClient<'a>,BytesN<32>,BytesN<32>){
 let (c,v1,v2)=setup(env);let a=q_create(env,&c,"vaults",&v1,0);
 assert_eq!(c.create_fleet(&s(env,"vaults"),&v1,&0,&EXP,&a),1);(c,v1,v2)}

#[test] fn quorum_create_and_upgrade_isolation_and_replay(){
 let env=Env::default();let(c,v1,v2)=with_fleet(&env);
 assert_eq!(c.threshold(),2);assert_eq!(c.signer_count(),3);
 let a=q_create(&env,&c,"payments",&v1,0);assert_eq!(c.create_fleet(&s(&env,"payments"),&v1,&0,&EXP,&a),1);
 let a=q_upgrade(&env,&c,"vaults",&v2,0);assert_eq!(c.upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a),1);
 assert_eq!(c.current_wasm(&s(&env,"vaults")),Some(v2.clone()));assert_eq!(c.current_wasm(&s(&env,"payments")),Some(v1));
 assert_eq!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a),Err(Ok(GovernorError::BadNonce)));}
#[test] fn single_signer_insufficient(){
 let env=Env::default();let(c,v1,v2)=with_fleet(&env);
 let p=payload(&c,b"testudo-upgrade-v2:",&[b"vaults",&v2.to_array()],0);
 let a=ap(&env,&[(0,sig(&env,&kp(7),&p,UPGRADE_CONTEXT))]);
 assert_eq!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a),Err(Ok(GovernorError::InsufficientApprovals)));
 assert_eq!(c.nonce(),0);assert_eq!(c.current_wasm(&s(&env,"vaults")),Some(v1));}
#[test] fn duplicate_signer_rejected(){
 let env=Env::default();let(c,_v1,v2)=with_fleet(&env);
 let p=payload(&c,b"testudo-upgrade-v2:",&[b"vaults",&v2.to_array()],0);
 let one=sig(&env,&kp(7),&p,UPGRADE_CONTEXT);
 let a=ap(&env,&[(0,one.clone()),(0,one)]);
 assert_eq!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a),Err(Ok(GovernorError::DuplicateSigner)));assert_eq!(c.nonce(),0);}
#[test] fn non_member_and_unknown_index_rejected(){
 let env=Env::default();let(c,_v1,v2)=with_fleet(&env);
 let p=payload(&c,b"testudo-upgrade-v2:",&[b"vaults",&v2.to_array()],0);
 // attacker (seed 9) claiming index 0 + valid index1
 let a=ap(&env,&[(0,sig(&env,&kp(9),&p,UPGRADE_CONTEXT)),(1,sig(&env,&kp(11),&p,UPGRADE_CONTEXT))]);
 assert!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a).is_err());
 let a=ap(&env,&[(0,sig(&env,&kp(7),&p,UPGRADE_CONTEXT)),(9,sig(&env,&kp(11),&p,UPGRADE_CONTEXT))]);
 assert_eq!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a),Err(Ok(GovernorError::UnknownSigner)));
 assert_eq!(c.nonce(),0);}
#[test] fn any_two_of_three_works(){
 let env=Env::default();let(c,_v1,v2)=with_fleet(&env);
 let p=payload(&c,b"testudo-upgrade-v2:",&[b"vaults",&v2.to_array()],0);
 let a=ap(&env,&[(2,sig(&env,&kp(13),&p,UPGRADE_CONTEXT)),(0,sig(&env,&kp(7),&p,UPGRADE_CONTEXT))]);
 assert_eq!(c.upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a),1);}
#[test] fn cross_action_and_cross_tag_rejected(){
 let env=Env::default();let(c,v1,v2)=with_fleet(&env);
 let a=q_create(&env,&c,"payments",&v1,0);c.create_fleet(&s(&env,"payments"),&v1,&0,&EXP,&a);
 let a=q_upgrade(&env,&c,"vaults",&v2,0);
 assert!(c.try_upgrade(&s(&env,"payments"),&v2,&0,&EXP,&a).is_err());
 let a=q_create(&env,&c,"vaults",&v2,0);
 assert!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a).is_err());
 let a=q_upgrade(&env,&c,"other",&v1,0);
 assert!(c.try_create_fleet(&s(&env,"other"),&v1,&0,&EXP,&a).is_err());
 assert_eq!(c.nonce(),0);}
#[test] fn rotation_under_quorum_old_signers_dead(){
 let env=Env::default();let(c,v1,v2)=with_fleet(&env);
 let new=[21u8,23,29];let before=c.signer_set_sha256_view();
 // single approval insufficient to rotate
 let p=rotate_payload_bytes(&c,&new,2,0);
 let single=ap(&env,&[(0,sig(&env,&kp(7),&p,ROTATE_CONTEXT))]);
 assert_eq!(c.try_rotate_signers(&pks(&env,&new),&2,&0,&EXP,&single,&counters(&env,&c,&new,2,0)),
   Err(Ok(GovernorError::InsufficientApprovals)));
 // missing one countersignature rejected
 let partial=ap(&env,&[(0,sig(&env,&kp(21),&p,ROTATE_CONTEXT)),(1,sig(&env,&kp(23),&p,ROTATE_CONTEXT))]);
 assert!(c.try_rotate_signers(&pks(&env,&new),&2,&0,&EXP,&q_rotate(&env,&c,&new,2,0),&partial).is_err());
 // garbage new signer cannot countersign
 let mut garbage_set=pks(&env,&new);garbage_set.set(2,BytesN::from_array(&env,&[0u8;PUBLIC_KEY_LEN]));
 assert!(c.try_rotate_signers(&garbage_set,&2,&0,&EXP,&q_rotate(&env,&c,&new,2,0),&counters(&env,&c,&new,2,0)).is_err());
 assert_eq!(c.nonce(),0);
 // valid rotation
 assert_eq!(c.rotate_signers(&pks(&env,&new),&2,&0,&EXP,&q_rotate(&env,&c,&new,2,0),&counters(&env,&c,&new,2,0)),1);assert_eq!(c.nonce(),1);
 assert_ne!(c.signer_set_sha256_view(),before);
 // replay rejected
 assert_eq!(c.try_rotate_signers(&pks(&env,&new),&2,&0,&EXP,&q_rotate(&env,&c,&new,2,0),&counters(&env,&c,&new,2,0)),
   Err(Ok(GovernorError::BadNonce)));
 // old quorum dead
 let a=q_upgrade(&env,&c,"vaults",&v2,0);
 assert!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a).is_err());
 assert_eq!(c.current_wasm(&s(&env,"vaults")),Some(v1));
 // new quorum works
 let p=payload_e(&c,b"testudo-upgrade-v2:",&[b"vaults",&v2.to_array()],1,0,EXP);
 let a=ap(&env,&[(0,sig(&env,&kp(21),&p,UPGRADE_CONTEXT)),(2,sig(&env,&kp(29),&p,UPGRADE_CONTEXT))]);
 assert_eq!(c.upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a),1);}
#[test] fn invalid_quorum_rejected_on_rotate(){
 let env=Env::default();let(c,_v1,_v2)=with_fleet(&env);
 for (seeds,t) in [(&[21u8][..],2u32),(&[21u8,21,29][..],2),(&[21u8,23,29][..],0),(&[21u8,23,29][..],1),(&[21u8,23][..],2),(&[21u8,23,29][..],3),(&[21u8,23,29][..],4)]{
  assert_eq!(c.try_rotate_signers(&pks(&env,seeds),&t,&0,&EXP,&q_rotate(&env,&c,seeds,t,0),&counters(&env,&c,seeds,t,0)),
    Err(Ok(GovernorError::InvalidQuorum)));}
 assert_eq!(c.nonce(),0);}
#[test] fn templates_register_and_create_from_template(){
 let env=Env::default();let(c,v1,v2)=setup(&env);
 let a=q(&env,&c,b"testudo-register-template-v2:",TEMPLATE_CONTEXT,&[b"vaults-v1",&v1.to_array()],0);
 assert_eq!(c.register_template(&s(&env,"vaults-v1"),&v1,&0,&EXP,&a),1);
 assert_eq!(c.template_wasm(&s(&env,"vaults-v1")),Some(v1.clone()));
 // duplicate + unknown
 let a=q(&env,&c,b"testudo-register-template-v2:",TEMPLATE_CONTEXT,&[b"vaults-v1",&v2.to_array()],1);
 assert_eq!(c.try_register_template(&s(&env,"vaults-v1"),&v2,&1,&EXP,&a),Err(Ok(GovernorError::TemplateExists)));
 let a=q(&env,&c,b"testudo-create-from-template-v2:",FROM_TEMPLATE_CONTEXT,&[b"game",&v1.to_array()],0);
 // note payload above intentionally wrong shape for unknown check order: unknown template errors first
 assert_eq!(c.try_create_fleet_from_template(&s(&env,"game"),&s(&env,"nope"),&0,&EXP,&a),Err(Ok(GovernorError::UnknownTemplate)));
 // single signer cannot register
 let p=payload(&c,b"testudo-register-template-v2:",&[b"game-v1",&v1.to_array()],0);
 let single=ap(&env,&[(0,sig(&env,&kp(7),&p,TEMPLATE_CONTEXT))]);
 assert_eq!(c.try_register_template(&s(&env,"game-v1"),&v1,&0,&EXP,&single),Err(Ok(GovernorError::InsufficientApprovals)));
 // create from template, payload binds tag+template+wasm
 let a=q(&env,&c,b"testudo-create-from-template-v2:",FROM_TEMPLATE_CONTEXT,&[b"vaults",b"vaults-v1",&v1.to_array()],0);
 assert_eq!(c.create_fleet_from_template(&s(&env,"vaults"),&s(&env,"vaults-v1"),&0,&EXP,&a),1);
 assert_eq!(c.current_wasm(&s(&env,"vaults")),Some(v1));
 assert_eq!(c.templates().len(),1);}
#[test] fn stress_garbage_bitflip_wrong_nonce_unknown_duplicate(){
 let env=Env::default();let(c,v1,v2)=with_fleet(&env);
 let garbage=BytesN::<SIGNATURE_LEN>::from_array(&env,&[0u8;SIGNATURE_LEN]);
 let p=payload(&c,b"testudo-upgrade-v2:",&[b"vaults",&v2.to_array()],0);
 let a=ap(&env,&[(0,garbage),(1,sig(&env,&kp(11),&p,UPGRADE_CONTEXT))]);
 assert!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a).is_err());
 let mut arr=sig(&env,&kp(7),&p,UPGRADE_CONTEXT).to_array();arr[50]^=1;
 let a=ap(&env,&[(0,BytesN::from_array(&env,&arr)),(1,sig(&env,&kp(11),&p,UPGRADE_CONTEXT))]);
 assert!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a).is_err());
 let a=q_upgrade(&env,&c,"vaults",&v2,5);
 assert_eq!(c.try_upgrade(&s(&env,"vaults"),&v2,&5,&EXP,&a),Err(Ok(GovernorError::BadNonce)));
 let a=q_upgrade(&env,&c,"ghost",&v2,0);
 assert_eq!(c.try_upgrade(&s(&env,"ghost"),&v2,&0,&EXP,&a),Err(Ok(GovernorError::UnknownFleet)));
 let a=q_create(&env,&c,"vaults",&v1,1);
 assert_eq!(c.try_create_fleet(&s(&env,"vaults"),&v1,&1,&EXP,&a),Err(Ok(GovernorError::FleetExists)));
 for tag in ["","a:b"]{let a=q_create(&env,&c,tag,&v1,0);
  assert_eq!(c.try_create_fleet(&s(&env,tag),&v1,&0,&EXP,&a),Err(Ok(GovernorError::InvalidTag)));}
 assert_eq!(c.nonce(),0);assert_eq!(c.current_wasm(&s(&env,"vaults")),Some(v1));}
#[test] fn stress_nonce_griefing_and_nonexistent_wasm(){
 let env=Env::default();let(c,v1,v2)=with_fleet(&env);
 for _ in 0..5{
  let p=payload(&c,b"testudo-upgrade-v2:",&[b"vaults",&v2.to_array()],0);
  let a=ap(&env,&[(0,sig(&env,&kp(9),&p,UPGRADE_CONTEXT)),(1,sig(&env,&kp(11),&p,UPGRADE_CONTEXT))]);
  assert!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a).is_err());assert_eq!(c.nonce(),0);}
 let fake=BytesN::<32>::from_array(&env,&[42u8;32]);
 let a=q_upgrade(&env,&c,"vaults",&fake,0);
 assert!(c.try_upgrade(&s(&env,"vaults"),&fake,&0,&EXP,&a).is_err());
 assert_eq!(c.nonce(),0);assert_eq!(c.current_wasm(&s(&env,"vaults")),Some(v1));
 let a=q_upgrade(&env,&c,"vaults",&v2,0);assert_eq!(c.upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a),1);}
#[test] fn extend_ttl_and_deploy_auth(){
 let env=Env::default();let(c,_v1,_v2)=with_fleet(&env);
 c.extend_ttl(&s(&env,"vaults"),&100_000,&500_000);
 assert_eq!(c.try_extend_ttl(&s(&env,"ghost"),&100_000,&500_000),Err(Ok(GovernorError::UnknownFleet)));
 let salt=BytesN::<32>::from_array(&env,&[1u8;32]);
 assert!(c.try_deploy_fleet(&s(&env,"vaults"),&salt,&s(&env,"x"),&0).is_err());}

#[test] fn expiry_expired_and_too_far_rejected(){
 use soroban_sdk::testutils::Ledger as _;
 let env=Env::default();let(c,_v1,v2)=with_fleet(&env);
 env.ledger().set_sequence_number(500);
 // signed expiry 499 < seq 500
 let p=payload_e(&c,b"testudo-upgrade-v2:",&[b"vaults",&v2.to_array()],0,0,499);
 let a=ap(&env,&[(0,sig(&env,&kp(7),&p,UPGRADE_CONTEXT)),(1,sig(&env,&kp(11),&p,UPGRADE_CONTEXT))]);
 assert_eq!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&499,&a),Err(Ok(GovernorError::ExpiredApproval)));
 // expiry beyond window
 let far=500+100_001;
 let p=payload_e(&c,b"testudo-upgrade-v2:",&[b"vaults",&v2.to_array()],0,0,far);
 let a=ap(&env,&[(0,sig(&env,&kp(7),&p,UPGRADE_CONTEXT)),(1,sig(&env,&kp(11),&p,UPGRADE_CONTEXT))]);
 assert_eq!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&far,&a),Err(Ok(GovernorError::ExpiryTooFar)));
 // expiry tamper: signed 1000, submitted 999 fails verification
 let a=q_upgrade(&env,&c,"vaults",&v2,0);
 assert!(c.try_upgrade(&s(&env,"vaults"),&v2,&0,&999,&a).is_err());
 // valid expiry works
 assert_eq!(c.upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&a),1);}
#[test] fn per_scope_nonce_independence(){
 let env=Env::default();let(c,v1,v2)=with_fleet(&env);
 // collect vaults upgrade approval first
 let up=q_upgrade(&env,&c,"vaults",&v2,0);
 // unrelated payments create + upgrade do not invalidate it
 let a=q_create(&env,&c,"payments",&v1,0);c.create_fleet(&s(&env,"payments"),&v1,&0,&EXP,&a);
 let a=q_upgrade(&env,&c,"payments",&v2,0);c.upgrade(&s(&env,"payments"),&v2,&0,&EXP,&a);
 assert_eq!(c.nonce_for(&s(&env,"upgrade:vaults")),0);
 assert_eq!(c.upgrade(&s(&env,"vaults"),&v2,&0,&EXP,&up),1);
 assert_eq!(c.nonce_for(&s(&env,"upgrade:vaults")),1);}
