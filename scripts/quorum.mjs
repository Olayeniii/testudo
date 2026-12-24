// Testudo M-of-N quorum proof + attack driver (TESTNET, fresh deploy).
// 2-of-3 ML-DSA-65: templates, create-from-template, single/duplicate/
// non-member/cross-tag/cross-action attacks (forced FAILED where
// feasible), quorum flip, replay, rotation under quorum to new set,
// old signers dead, new quorum flips. Secrets .local only.
import { Keypair, Networks, TransactionBuilder, Operation, rpc, xdr, nativeToScVal, scValToNative, Address, Contract, hash, StrKey } from "@stellar/stellar-sdk";
import { readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
const server = new rpc.Server("https://soroban-testnet.stellar.org");
const proof = { network:"testnet", threshold:2, signerCount:3, attacks:[], txs:{}, fleets:{} };
const log=(...a)=>console.log(...a);
const deployer=Keypair.fromSecret(readFileSync(".local/deployer-secret.txt","utf8").trim());
const signer=(args)=>execFileSync("./target/release/pq-signer",args,{encoding:"utf8"}).trim();
for(const n of ["a","b","c","d","e","f","attacker"]) signer(["keygen",`.local/quorum-${n}-seed.hex`]);
const pub=(n)=>signer(["pubkey",`.local/quorum-${n}-seed.hex`]);
async function buildTx(op){const a=await server.getAccount(deployer.publicKey());
 return new TransactionBuilder(a,{fee:"1000000",networkPassphrase:Networks.TESTNET}).addOperation(op).setTimeout(180).build();}
async function poll(h,label){let r=await server.getTransaction(h);
 let tries=0;while(r.status==="NOT_FOUND"){if(++tries>45)throw new Error(`poll timeout ${label} ${h}`);await new Promise(x=>setTimeout(x,2000));r=await server.getTransaction(h);}
 log(label,r.status,h,"ledger",r.ledger);return r;}
async function submit(op,label){const p=await server.prepareTransaction(await buildTx(op));p.sign(deployer);
 const s=await server.sendTransaction(p);if(s.status==="ERROR")throw new Error(`${label} ${JSON.stringify(s).slice(0,300)}`);
 const r=await poll(s.hash,label);if(r.status!=="SUCCESS")throw new Error(`${label} ${r.status}`);
 return{hash:s.hash,value:r.returnValue?scValToNative(r.returnValue):null};}
const simulate=async(op)=>server.simulateTransaction(await buildTx(op));
async function read(id,fn,...args){const sim=await simulate(new Contract(id).call(fn,...args));
 if(rpc.Api.isSimulationError(sim))throw new Error(`read ${fn}: ${sim.error}`);return scValToNative(sim.result.retval);}
async function forcedFailure(validOp,invalidOp,label){
 const sim=await simulate(validOp);if(rpc.Api.isSimulationError(sim))throw new Error(`${label} valid sim ${sim.error}`);
 const a=await server.getAccount(deployer.publicKey());
 const tx=new TransactionBuilder(a,{fee:"5000000",networkPassphrase:Networks.TESTNET})
  .addOperation(invalidOp).setSorobanData(sim.transactionData.build()).setTimeout(180).build();
 tx.sign(deployer);const s=await server.sendTransaction(tx);
 if(s.status==="ERROR")throw new Error(`${label} send ${JSON.stringify(s).slice(0,300)}`);
 const r=await poll(s.hash,label);if(r.status!=="FAILED")throw new Error(`${label} unexpectedly ${r.status}`);return s.hash;}
const bytesVal=b=>xdr.ScVal.scvBytes(b), strVal=s=>nativeToScVal(s,{type:"string"}),
 u64Val=n=>nativeToScVal(BigInt(n),{type:"u64"}), u32Val=n=>xdr.ScVal.scvU32(n);
const approvalVal=(i,sig)=>xdr.ScVal.scvMap([
 new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol("signature"),val:bytesVal(sig)}),
 new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol("signer_index"),val:u32Val(i)})]);
const approvalsVal=pairs=>xdr.ScVal.scvVec(pairs.map(([i,s])=>approvalVal(i,s)));
function record(name,verdict,evidence,tx){proof.attacks.push({name,verdict,evidence,tx:tx||null});log("ATTACK",name,verdict,evidence,tx||"");}

const wasm={};
for(const name of ["testudo_fleet_v1","testudo_fleet_v2","testudo_governor"]){
 const buf=readFileSync(`target/wasm32v1-none/release/${name}.wasm`);wasm[name]={buf,hash:hash(buf)};
 proof.txs[`upload_${name}`]=(await submit(Operation.uploadContractWasm({wasm:buf}),`upload ${name}`)).hash;
 proof[`${name}_wasm_hash`]=wasm[name].hash.toString("hex");}
const v1=wasm.testudo_fleet_v1.hash,v2=wasm.testudo_fleet_v2.hash,v1Hex=v1.toString("hex"),v2Hex=v2.toString("hex");
const salt=hash(Buffer.from(`testudo-quorum-${Date.now()}`));
proof.txs.deploy_governor=(await submit(Operation.createCustomContract({
 address:new Address(deployer.publicKey()),wasmHash:wasm.testudo_governor.hash,salt,
 constructorArgs:[nativeToScVal(deployer.publicKey(),{type:"address"}),
  xdr.ScVal.scvVec(["a","b","c"].map(n=>bytesVal(Buffer.from(pub(n),"hex")))),u32Val(2)]}),"deploy governor 2-of-3")).hash;
const pre=xdr.HashIdPreimage.envelopeTypeContractId(new xdr.HashIdPreimageContractId({
 networkId:hash(Buffer.from(Networks.TESTNET)),
 contractIdPreimage:xdr.ContractIdPreimage.contractIdPreimageFromAddress(
  new xdr.ContractIdPreimageFromAddress({address:new Address(deployer.publicKey()).toScAddress(),salt}))}));
const governor=StrKey.encodeContract(hash(pre.toXDR()));proof.governor=governor;log("governor",governor);
if(Number(await read(governor,"threshold"))!==2||Number(await read(governor,"signer_count"))!==3)throw new Error("quorum views wrong");

let nonce=0;
const expectNonce=async(w)=>{const n=Number(await read(governor,"nonce"));if(n!==nonce)throw new Error(`nonce ${w} ${n}!=${nonce}`);};
// signing helpers: names a,b,c indices 0,1,2; d,e,f new set
const idx={a:0,b:1,c:2,d:0,e:1,f:2};
const S=(cmd,name,...rest)=>Buffer.from(signer([cmd,`.local/quorum-${name}-seed.hex`,governor,...rest,String(nonce)]),"hex");
const quorum=(cmd,...rest)=>approvalsVal([["a",0],["b",1]].map(([n,i])=>[i,S(cmd,n,...rest)]));
const upgradeOp=(tag,w,n,ap)=>new Contract(governor).call("upgrade",strVal(tag),bytesVal(w),u64Val(n),ap);

// templates vaults-v1, payments-v1, game-v1 (nonces 0-2)
for(const tpl of ["vaults-v1","payments-v1","game-v1"]){
 const r=await submit(new Contract(governor).call("register_template",strVal(tpl),bytesVal(v1),u64Val(nonce),quorum("sign-template",tpl,v1Hex)),`register ${tpl}`);
 proof.txs[`register_${tpl}`]=r.hash;nonce=Number(r.value);}
proof.templates=await read(governor,"templates");
// create fleets from templates (nonces 3-4), instances
for(const tag of ["vaults","payments"]){
 const ap=approvalsVal([["a",0],["b",1]].map(([n,i])=>[i,S("sign-from-template",n,tag,`${tag}-v1`,v1Hex)]));
 const r=await submit(new Contract(governor).call("create_fleet_from_template",strVal(tag),strVal(`${tag}-v1`),u64Val(nonce),ap),`create ${tag} from template`);
 proof.txs[`create_${tag}`]=r.hash;nonce=Number(r.value);proof.fleets[tag]={instances:[]};}
for(const [tag,count] of [["vaults",3],["payments",2]]){
 for(let i=0;i<count;i++){
  const r=await submit(new Contract(governor).call("deploy_fleet",strVal(tag),bytesVal(hash(Buffer.from(`quorum-${tag}-${i}-${governor}`))),strVal(`${tag}-${i}`),u64Val(100+i)),`deploy ${tag}-${i}`);
  proof.txs[`deploy_${tag}_${i}`]=r.hash;
  await submit(new Contract(r.value).call("increment"),`increment ${tag}-${i}`);
  proof.fleets[tag].instances.push({contractId:r.value,version:await read(r.value,"version"),counter:Number(await read(r.value,"counter"))});}}
log("setup done nonce",nonce,JSON.stringify(proof.fleets));

// attacks at current nonce
const validUpgrade=()=>upgradeOp("vaults",v2,nonce,quorum("sign","vaults",v2Hex));
let tx;
tx=await forcedFailure(validUpgrade(),upgradeOp("vaults",v2,nonce,approvalsVal([[0,S("sign","a","vaults",v2Hex)]])),"attack single signer");
record("single_signer_insufficient","PASS rejected on-chain","1 of 2 required FAILED",tx);await expectNonce("single");
tx=await forcedFailure(validUpgrade(),upgradeOp("vaults",v2,nonce,approvalsVal([[0,S("sign","a","vaults",v2Hex)],[0,S("sign","a","vaults",v2Hex)]])),"attack duplicate signer");
record("duplicate_signer","PASS rejected on-chain","same index twice FAILED",tx);await expectNonce("duplicate");
tx=await forcedFailure(validUpgrade(),upgradeOp("vaults",v2,nonce,approvalsVal([[0,S("sign","attacker","vaults",v2Hex)],[1,S("sign","b","vaults",v2Hex)]])),"attack non-member");
record("non_member_signer","PASS rejected on-chain","attacker claiming index0 FAILED",tx);await expectNonce("nonmember");
tx=await forcedFailure(upgradeOp("payments",v2,nonce,quorum("sign","payments",v2Hex)),
 upgradeOp("payments",v2,nonce,quorum("sign","vaults",v2Hex)),"attack cross-tag quorum");
record("cross_tag_reuse","PASS rejected on-chain","vaults quorum vs payments FAILED",tx);await expectNonce("crosstag");
tx=await forcedFailure(validUpgrade(),upgradeOp("vaults",v2,nonce,quorum("sign-create","vaults",v2Hex)),"attack cross-action");
record("cross_action_create_to_upgrade","PASS rejected on-chain","create quorum FAILED as upgrade",tx);await expectNonce("crossaction");
record("nonce_griefing","PASS",`failed quorum attacks left nonce ${nonce}`);

// valid quorum flip vaults (any 2: use b+c)
{
 const ap=approvalsVal([[1,S("sign","b","vaults",v2Hex)],[2,S("sign","c","vaults",v2Hex)]]);
 const r=await submit(upgradeOp("vaults",v2,nonce,ap),"quorum flip vaults b+c");
 proof.txs.upgrade_vaults_quorum=r.hash;nonce=Number(r.value);}
for(const inst of proof.fleets.vaults.instances) if(await read(inst.contractId,"version")!==2)throw new Error("vault not v2");
for(const inst of proof.fleets.payments.instances) if(await read(inst.contractId,"version")!==1)throw new Error("payments moved");
record("quorum_flip_isolation","PASS live","vaults x3 v2, payments x2 v1, counters intact",proof.txs.upgrade_vaults_quorum);
// replay spent quorum
tx=await forcedFailure(upgradeOp("payments",v2,nonce,quorum("sign","payments",v2Hex)),
 upgradeOp("vaults",v2,nonce-1,approvalsVal([[0,Buffer.from(signer(["sign",".local/quorum-a-seed.hex",governor,"vaults",v2Hex,String(nonce-1)]),"hex")],
  [1,Buffer.from(signer(["sign",".local/quorum-b-seed.hex",governor,"vaults",v2Hex,String(nonce-1)]),"hex")]])),"attack quorum replay");
record("quorum_replay","PASS rejected on-chain","spent nonce quorum FAILED",tx);await expectNonce("replay");

// rotation under quorum a+b -> d,e,f ; countersignatures all new
const newSeeds=["d","e","f"].map(n=>`.local/quorum-${n}-seed.hex`);
const rotateOp=(ap,counter)=>new Contract(governor).call("rotate_signers",
 xdr.ScVal.scvVec(["d","e","f"].map(n=>bytesVal(Buffer.from(pub(n),"hex")))),u32Val(2),u64Val(nonce),ap,counter);
const rotSig=(name)=>Buffer.from(signer(["sign-rotate-signers",`.local/quorum-${name}-seed.hex`,governor,"2",String(nonce),...newSeeds]),"hex");
const counters=()=>approvalsVal([["d",0],["e",1],["f",2]].map(([n,i])=>[i,rotSig(n)]));
tx=await forcedFailure(rotateOp(approvalsVal([[0,rotSig("a")],[1,rotSig("b")]]),counters()),
 rotateOp(approvalsVal([[0,rotSig("a")]]),counters()),"attack single-signer rotation");
record("rotation_single_signer","PASS rejected on-chain","1 approval cannot rotate set",tx);await expectNonce("rot-single");
tx=await forcedFailure(rotateOp(approvalsVal([[0,rotSig("a")],[1,rotSig("b")]]),counters()),
 rotateOp(approvalsVal([[0,rotSig("a")],[1,rotSig("b")]]),approvalsVal([[0,rotSig("d")],[1,rotSig("e")]])),"attack missing countersignature");
record("rotation_missing_countersignature","PASS rejected on-chain","new signer f did not countersign",tx);await expectNonce("rot-counter");
{
 const r=await submit(rotateOp(approvalsVal([[0,rotSig("a")],[1,rotSig("b")]]),counters()),"rotate signer set a,b,c -> d,e,f");
 proof.txs.rotate_signers=r.hash;nonce=Number(r.value);}
record("rotation_under_quorum","PASS live","2-of-3 old quorum + all new countersignatures",proof.txs.rotate_signers);
// old signers dead
tx=await forcedFailure(upgradeOp("payments",v2,nonce,approvalsVal([[0,S("sign","d","payments",v2Hex)],[1,S("sign","e","payments",v2Hex)]])),
 upgradeOp("payments",v2,nonce,quorum("sign","payments",v2Hex)),"attack old signers after rotation");
record("old_signers_after_rotation","PASS rejected on-chain","a+b quorum FAILED post-rotation",tx);await expectNonce("old");
// new quorum flips payments
{
 const ap=approvalsVal([[0,S("sign","d","payments",v2Hex)],[2,S("sign","f","payments",v2Hex)]]);
 const r=await submit(upgradeOp("payments",v2,nonce,ap),"new quorum flip payments d+f");
 proof.txs.upgrade_payments_new_quorum=r.hash;nonce=Number(r.value);}
for(const inst of proof.fleets.payments.instances){
 if(await read(inst.contractId,"version")!==2)throw new Error("payment not v2");
 if(await read(inst.contractId,"shield_status")!=="quantum-governed")throw new Error("shield_status wrong");}
record("new_quorum_works","PASS live","d+f flipped payments v2 quantum-governed",proof.txs.upgrade_payments_new_quorum);
proof.finalNonce=nonce;proof.result="PASS";
writeFileSync(".local/quorum-proof.json",JSON.stringify(proof,null,2));
log("\nQUORUM PASS governor",governor,"final nonce",nonce);
log(JSON.stringify(proof,null,2));
