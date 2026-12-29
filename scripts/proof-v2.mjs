// Testudo v2 proof+attack (TESTNET fresh). Secrets .local only.
import { Keypair, Networks, TransactionBuilder, Operation, rpc, xdr, nativeToScVal, scValToNative, Address, Contract, hash, StrKey } from "@stellar/stellar-sdk";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
mkdirSync(".local",{recursive:true});
const server=new rpc.Server("https://soroban-testnet.stellar.org");
const proof={network:"testnet",attacks:[],txs:{}};const log=(...a)=>console.log(...a);
let deployer;
if(existsSync(".local/deployer-secret.txt")) deployer=Keypair.fromSecret(readFileSync(".local/deployer-secret.txt","utf8").trim());
else{deployer=Keypair.random();writeFileSync(".local/deployer-secret.txt",deployer.secret(),{mode:0o600});
 const r=await fetch(`https://friendbot.stellar.org/?addr=${deployer.publicKey()}`);log("friendbot",r.status);}
const netHex=hash(Buffer.from(Networks.TESTNET)).toString("hex");
const signer=args=>execFileSync("./target/release/pq-signer",args,{encoding:"utf8",env:{...process.env,TESTUDO_NETWORK_ID_HEX:netHex}}).trim();
for(const n of ["a","b","c","d","e","f","attacker"]) if(!existsSync(`.local/v2-${n}-seed.hex`)) signer(["keygen",`.local/v2-${n}-seed.hex`]);
const pub=n=>signer(["pubkey",`.local/v2-${n}-seed.hex`]);
async function buildTx(op){const a=await server.getAccount(deployer.publicKey());
 return new TransactionBuilder(a,{fee:"1000000",networkPassphrase:Networks.TESTNET}).addOperation(op).setTimeout(180).build();}
async function poll(h,label){let r=await server.getTransaction(h),t=0;
 while(r.status==="NOT_FOUND"){if(++t>45)throw new Error("poll "+label);await new Promise(x=>setTimeout(x,2000));r=await server.getTransaction(h);}
 log(label,r.status,h,"ledger",r.ledger);return r;}
async function submit(op,label){const p=await server.prepareTransaction(await buildTx(op));p.sign(deployer);
 const s=await server.sendTransaction(p);if(s.status==="ERROR")throw new Error(label+" "+JSON.stringify(s).slice(0,300));
 const r=await poll(s.hash,label);if(r.status!=="SUCCESS")throw new Error(label+" "+r.status);
 return{hash:s.hash,value:r.returnValue?scValToNative(r.returnValue):null};}
const simulate=async op=>server.simulateTransaction(await buildTx(op));
async function read(id,fn,...args){const sim=await simulate(new Contract(id).call(fn,...args));
 if(rpc.Api.isSimulationError(sim))throw new Error(`read ${fn}: ${sim.error}`);return scValToNative(sim.result.retval);}
async function forcedFailure(validOp,invalidOp,label){
 const sim=await simulate(validOp);if(rpc.Api.isSimulationError(sim))throw new Error(label+" valid sim "+sim.error);
 const a=await server.getAccount(deployer.publicKey());
 const tx=new TransactionBuilder(a,{fee:"5000000",networkPassphrase:Networks.TESTNET})
  .addOperation(invalidOp).setSorobanData(sim.transactionData.build()).setTimeout(180).build();
 tx.sign(deployer);const s=await server.sendTransaction(tx);
 if(s.status==="ERROR")throw new Error(label+" send "+JSON.stringify(s).slice(0,300));
 const r=await poll(s.hash,label);if(r.status!=="FAILED")throw new Error(label+" unexpectedly "+r.status);return s.hash;}
const bytesVal=b=>xdr.ScVal.scvBytes(b),strVal=s=>nativeToScVal(s,{type:"string"}),
 u64Val=n=>nativeToScVal(BigInt(n),{type:"u64"}),u32Val=n=>xdr.ScVal.scvU32(n);
const approvalVal=(i,sig)=>xdr.ScVal.scvMap([new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol("signature"),val:bytesVal(sig)}),
 new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol("signer_index"),val:u32Val(i)})]);
const approvalsVal=pairs=>xdr.ScVal.scvVec(pairs.map(([i,s])=>approvalVal(i,s)));
function record(name,verdict,evidence,tx){proof.attacks.push({name,verdict,evidence,tx:tx||null});log("CHECK",name,verdict,evidence,tx||"");}
const latest=async()=>(await server.getLatestLedger()).sequence;
let expiry=(await latest())+17000;
const wasm={};
for(const name of ["testudo_fleet_v1","testudo_fleet_v2","testudo_governor"]){
 const buf=readFileSync(`target/wasm32v1-none/release/${name}.wasm`);wasm[name]={buf,hash:hash(buf)};
 proof.txs[`upload_${name}`]=(await submit(Operation.uploadContractWasm({wasm:buf}),"upload "+name)).hash;
 proof[name+"_hash"]=wasm[name].hash.toString("hex");}
const v1=wasm.testudo_fleet_v1.hash,v2=wasm.testudo_fleet_v2.hash,v1Hex=v1.toString("hex"),v2Hex=v2.toString("hex");
const seedsABC=["a","b","c"].map(n=>`.local/v2-${n}-seed.hex`);
const salt=hash(Buffer.from(`testudo-v2-${Date.now()}`));
const predicted=(()=>{const pre0=xdr.HashIdPreimage.envelopeTypeContractId(new xdr.HashIdPreimageContractId({
 networkId:hash(Buffer.from(Networks.TESTNET)),
 contractIdPreimage:xdr.ContractIdPreimage.contractIdPreimageFromAddress(
  new xdr.ContractIdPreimageFromAddress({address:new Address(deployer.publicKey()).toScAddress(),salt}))}));
 return StrKey.encodeContract(hash(pre0.toXDR()));})();
const initCounters=approvalsVal(["a","b","c"].map((n,i)=>[i,Buffer.from(signer(["sign-init",`.local/v2-${n}-seed.hex`,predicted,deployer.publicKey(),"2",...seedsABC]),"hex")]));
proof.txs.deploy_governor=(await submit(Operation.createCustomContract({
 address:new Address(deployer.publicKey()),wasmHash:wasm.testudo_governor.hash,salt,
 constructorArgs:[nativeToScVal(deployer.publicKey(),{type:"address"}),
  xdr.ScVal.scvVec(["a","b","c"].map(n=>bytesVal(Buffer.from(pub(n),"hex")))),u32Val(2),initCounters]}),"deploy governor v2")).hash;
const pre=xdr.HashIdPreimage.envelopeTypeContractId(new xdr.HashIdPreimageContractId({
 networkId:hash(Buffer.from(Networks.TESTNET)),
 contractIdPreimage:xdr.ContractIdPreimage.contractIdPreimageFromAddress(
  new xdr.ContractIdPreimageFromAddress({address:new Address(deployer.publicKey()).toScAddress(),salt}))}));
const governor=StrKey.encodeContract(hash(pre.toXDR()));proof.governor=governor;log("governor",governor);
let epoch=0;
const S=(cmd,name,...rest)=>Buffer.from(signer([cmd,`.local/v2-${name}-seed.hex`,governor,...rest]),"hex");
const q=(cmd,nonce,exp,...rest)=>approvalsVal([["a",0],["b",1]].map(([n,i])=>[i,S(cmd,n,...rest,String(nonce),String(epoch),String(exp))]));
const upgradeOp=(tag,w,n,exp,ap)=>new Contract(governor).call("upgrade",strVal(tag),bytesVal(w),u64Val(n),u32Val(exp),ap);
const nonceFor=async scope=>Number(await read(governor,"nonce_for",strVal(scope)));
for(const tag of ["vaults","payments"]){
 const r=await submit(new Contract(governor).call("create_fleet",strVal(tag),bytesVal(v1),u64Val(0),u32Val(expiry),
  q("sign-create",0,expiry,tag,v1Hex)),"create "+tag);proof.txs["create_"+tag]=r.hash;}
for(const tag of ["vaults","payments"]){
 const r=await submit(new Contract(governor).call("deploy_fleet",strVal(tag),
  bytesVal(hash(Buffer.from(`v2-${tag}-${governor}`))),strVal(tag+"-0"),u64Val(100)),"deploy "+tag);
 proof.txs["deploy_"+tag]=r.hash;proof[tag+"_instance"]=r.value;}
record("registry","PASS live",JSON.stringify(await read(governor,"instances",strVal("vaults"))));
const pendingPayments=q("sign",0,expiry,"payments",v2Hex);
let tx=await forcedFailure(upgradeOp("vaults",v2,0,expiry,q("sign",0,expiry,"vaults",v2Hex)),
 upgradeOp("vaults",v2,0,1,q("sign",0,1,"vaults",v2Hex)),"attack expired");
record("expired_approval","PASS rejected on-chain","expiry 1 FAILED",tx);
const far=(await latest())+200000;
tx=await forcedFailure(upgradeOp("vaults",v2,0,expiry,q("sign",0,expiry,"vaults",v2Hex)),
 upgradeOp("vaults",v2,0,far,q("sign",0,far,"vaults",v2Hex)),"attack too far");
record("expiry_too_far","PASS rejected on-chain",">100k FAILED",tx);
const three=approvalsVal([["a",0],["b",1],["c",2]].map(([n,i])=>[i,S("sign",n,"vaults",v2Hex,"0",String(epoch),String(expiry))]));
tx=await forcedFailure(upgradeOp("vaults",v2,0,expiry,q("sign",0,expiry,"vaults",v2Hex)),
 upgradeOp("vaults",v2,0,expiry,three),"attack extra approval");
record("exact_threshold","PASS rejected on-chain","3 for threshold2 FAILED",tx);
const rotOp=(names,t,n,exp,ap,counter)=>new Contract(governor).call("rotate_signers",
 xdr.ScVal.scvVec(names.map(n=>bytesVal(Buffer.from(pub(n),"hex")))),u32Val(t),u64Val(n),u32Val(exp),ap,counter);
const rotSig=(name,names,t,n,exp)=>S("sign-rotate-signers",name,String(t),String(n),String(epoch),String(exp),...names.map(x=>`.local/v2-${x}-seed.hex`));
{const ap=approvalsVal([["a",0],["b",1]].map(([n,i])=>[i,rotSig(n,["d"],1,0,expiry)]));
 const counter=approvalsVal([[0,rotSig("d",["d"],1,0,expiry)]]);
 const sim=await simulate(rotOp(["d"],1,0,expiry,ap,counter));
 if(!rpc.Api.isSimulationError(sim))throw new Error("1-of-1 simulated ok");
 record("rotation_1_of_1","PASS rejected sim",String(sim.error).slice(0,160));}
{const r=await submit(upgradeOp("vaults",v2,0,expiry,q("sign",0,expiry,"vaults",v2Hex)),"flip vaults");proof.txs.flip_vaults=r.hash;}
if(await read(proof.vaults_instance,"version")!==2)throw new Error("vaults not v2");
{const r=await submit(upgradeOp("payments",v2,0,expiry,pendingPayments),"flip payments pending");proof.txs.flip_payments_pending=r.hash;}
record("cross_fleet_independence","PASS live","pending payments landed after vaults flip",proof.txs.flip_payments_pending);
tx=await forcedFailure(upgradeOp("vaults",v1,1,expiry,q("sign",1,expiry,"vaults",v1Hex)),
 upgradeOp("vaults",v2,0,expiry,q("sign",0,expiry,"vaults",v2Hex)),"attack replay");
record("replay","PASS rejected on-chain","spent nonce FAILED",tx);
const pendingRollback=q("sign",1,expiry,"vaults",v1Hex);
{const ap=approvalsVal([["a",0],["b",1]].map(([n,i])=>[i,S("sign-cancel",n,"upgrade:vaults","1",String(epoch),String(expiry))]));
 const r=await submit(new Contract(governor).call("cancel_scope",strVal("upgrade:vaults"),u64Val(1),u32Val(expiry),ap),"cancel scope");
 proof.txs.cancel_scope=r.hash;}
tx=await forcedFailure(upgradeOp("vaults",v1,2,expiry,q("sign",2,expiry,"vaults",v1Hex)),
 upgradeOp("vaults",v1,1,expiry,pendingRollback),"attack cancelled");
record("cancel_kills_pending","PASS rejected on-chain","cancelled FAILED",tx);
const preRotation=q("sign",2,expiry,"vaults",v1Hex);
{const ap=approvalsVal([["a",0],["b",1]].map(([n,i])=>[i,rotSig(n,["d","e","f"],2,0,expiry)]));
 const counter=approvalsVal([["d",0],["e",1],["f",2]].map(([n,i])=>[i,rotSig(n,["d","e","f"],2,0,expiry)]));
 const r=await submit(rotOp(["d","e","f"],2,0,expiry,ap,counter),"rotate d,e,f");
 proof.txs.rotate=r.hash;epoch=Number(await read(governor,"epoch_view"));}
record("rotation","PASS live","epoch "+epoch,proof.txs.rotate);
{const sim=await simulate(upgradeOp("vaults",v1,2,expiry,preRotation));
 if(!rpc.Api.isSimulationError(sim))throw new Error("pre-rotation still valid");
 record("rotation_kills_pending","PASS rejected sim",String(sim.error).slice(0,160));}
{const ap=approvalsVal([["d",0],["e",1]].map(([n,i])=>[i,S("sign",n,"vaults",v1Hex,"2",String(epoch),String(expiry))]));
 const r=await submit(upgradeOp("vaults",v1,2,expiry,ap),"rollback vaults");proof.txs.rollback=r.hash;}
if(await read(proof.vaults_instance,"version")!==1)throw new Error("rollback failed");
record("rollback_new_quorum","PASS live","vaults v1",proof.txs.rollback);
{const r=await submit(new Contract(governor).call("extend_all_ttl",u32Val(600000),u32Val(600000)),"extend_all_ttl");
 proof.txs.extend_all_ttl=r.hash;record("ttl_all","PASS live","refs+governor",r.hash);}
proof.epoch=epoch;proof.nonces={vaults:await nonceFor("upgrade:vaults"),payments:await nonceFor("upgrade:payments"),rotate:await nonceFor("rotate")};
proof.result="PASS";writeFileSync(".local/proof-v2.json",JSON.stringify(proof,null,2));
log("\nPROOF V2 PASS governor",governor,JSON.stringify(proof.nonces));
