// Testudo DEMO fleet deployment (Stellar TESTNET only).
// Deploys a FRESH governor (post-stress fixed code) + two fleets
// ("vaults" x3, "payments" x2) all on v1, ready for live flips from
// the console. Stops there: no upgrade is performed, so the console
// demo can flip vaults -> v2 live (nonce 4) and payments -> v2
// (nonce 5), in any order, 2-of-3 PQ approvals each.
//
// Secrets stay in .local/ (gitignored, 0600): deployer classic
// secret (reused), demo ML-DSA seed (.local/demo-a-seed.hex, fresh
// each run). Prints only public IDs / tx hashes; machine-readable
// record lands in .local/demo-proof.json. See CONSOLE-SPEC.md and
// DEMO-FLEET.md.
import {
  Keypair, Networks, TransactionBuilder, Operation, rpc, xdr,
  nativeToScVal, scValToNative, Address, Contract, hash, StrKey,
} from "@stellar/stellar-sdk";
import { readFileSync, writeFileSync, existsSync, chmodSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";

const RPC = "https://soroban-testnet.stellar.org";
const server = new rpc.Server(RPC);
const proof = { network: "testnet", purpose: "console demo fleet, all v1, live-flip ready", txs: {}, fleets: {} };
const log = (...a) => console.log(...a);
const sha256hex = (buf) => createHash("sha256").update(buf).digest("hex");

let deployer;
if (existsSync(".local/deployer-secret.txt")) {
  deployer = Keypair.fromSecret(readFileSync(".local/deployer-secret.txt", "utf8").trim());
} else {
  deployer = Keypair.random();
  writeFileSync(".local/deployer-secret.txt", deployer.secret());
  chmodSync(".local/deployer-secret.txt", 0o600);
  const res = await fetch(`https://friendbot.stellar.org?addr=${deployer.publicKey()}`);
  const body = await res.json();
  if (!body.successful) throw new Error(`friendbot failed: ${JSON.stringify(body).slice(0, 300)}`);
  proof.txs.friendbot = body.hash;
}
proof.admin = deployer.publicKey();
log("admin (classic, deploy_fleet only)", deployer.publicKey());

const signer = (args) => execFileSync("./target/release/pq-signer", args, { encoding: "utf8" }).trim();
for (const n of ["a","b","c"]) signer(["keygen", `.local/demo-${n}-seed.hex`]); // fresh 2-of-3 demo signer set
const pubkeysHex = ["a","b","c"].map(n=>signer(["pubkey", `.local/demo-${n}-seed.hex`]));
proof.threshold = 2; proof.signerCount = 3;
proof.signerSetSha256 = sha256hex(Buffer.concat([Buffer.from([0,0,0,2,0,0,0,3]), ...pubkeysHex.map(h=>Buffer.from(h,"hex"))]));
log("demo signer set sha256 (2-of-3)", proof.signerSetSha256);

async function buildTx(op) {
  const account = await server.getAccount(deployer.publicKey());
  return new TransactionBuilder(account, { fee: "1000000", networkPassphrase: Networks.TESTNET })
    .addOperation(op).setTimeout(180).build();
}
async function poll(hashHex, label) {
  let result = await server.getTransaction(hashHex);
  while (result.status === "NOT_FOUND") {
    await new Promise((r) => setTimeout(r, 2000));
    result = await server.getTransaction(hashHex);
  }
  log(label, result.status, hashHex, "ledger", result.ledger);
  return result;
}
async function submit(op, label) {
  const prepared = await server.prepareTransaction(await buildTx(op));
  prepared.sign(deployer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") throw new Error(`${label} send error: ${JSON.stringify(sent).slice(0, 400)}`);
  const result = await poll(sent.hash, label);
  if (result.status !== "SUCCESS") throw new Error(`${label} failed on-chain: ${result.status}`);
  return { hash: sent.hash, result };
}
async function read(contractId, fn, ...args) {
  const sim = await server.simulateTransaction(await buildTx(new Contract(contractId).call(fn, ...args)));
  if (rpc.Api.isSimulationError(sim)) throw new Error(`read ${fn} sim error: ${sim.error}`);
  return scValToNative(sim.result.retval);
}
async function call(contractId, fn, label, ...args) {
  const { hash: h, result } = await submit(new Contract(contractId).call(fn, ...args), label);
  return { hash: h, value: result.returnValue ? scValToNative(result.returnValue) : null };
}
const bytesVal = (buf) => xdr.ScVal.scvBytes(buf);
const approvalVal = (idx, sig) => xdr.ScVal.scvMap([
  new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("signature"), val: bytesVal(sig) }),
  new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("signer_index"), val: xdr.ScVal.scvU32(idx) }),
]);
const approvalsVal = (pairs) => xdr.ScVal.scvVec(pairs.map(([i,s])=>approvalVal(i,s)));
const strVal = (s) => nativeToScVal(s, { type: "string" });
const u64Val = (n) => nativeToScVal(BigInt(n), { type: "u64" });

// --- upload Wasm (fixed governor + fleet v1/v2) ---
const wasm = {};
for (const name of ["testudo_fleet_v1", "testudo_fleet_v2", "testudo_governor"]) {
  const buf = readFileSync(`target/wasm32v1-none/release/${name}.wasm`);
  wasm[name] = { buf, hash: hash(buf) };
  const { hash: h } = await submit(Operation.uploadContractWasm({ wasm: buf }), `upload ${name}`);
  proof.txs[`upload_${name}`] = h;
  proof[`${name}_wasm_hash`] = wasm[name].hash.toString("hex");
  log(name, "wasm hash", proof[`${name}_wasm_hash`]);
}
const v1Hex = wasm.testudo_fleet_v1.hash.toString("hex");

// --- deploy governor ---
const govSalt = hash(Buffer.from(`testudo-governor-demo-${Date.now()}`));
const { hash: govDeployTx } = await submit(
  Operation.createCustomContract({
    address: new Address(deployer.publicKey()),
    wasmHash: wasm.testudo_governor.hash,
    salt: govSalt,
    constructorArgs: [
      nativeToScVal(deployer.publicKey(), { type: "address" }),
      xdr.ScVal.scvVec(pubkeysHex.map(h=>bytesVal(Buffer.from(h,"hex")))),
      xdr.ScVal.scvU32(2),
    ],
  }),
  "deploy governor",
);
proof.txs.deploy_governor = govDeployTx;
const preimage = xdr.HashIdPreimage.envelopeTypeContractId(
  new xdr.HashIdPreimageContractId({
    networkId: hash(Buffer.from(Networks.TESTNET)),
    contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
      new xdr.ContractIdPreimageFromAddress({
        address: new Address(deployer.publicKey()).toScAddress(),
        salt: govSalt,
      }),
    ),
  }),
);
const governor = StrKey.encodeContract(hash(preimage.toXDR()));
proof.governor = governor;
log("governor", governor);
const onChainKeyHash = Buffer.from(await read(governor, "signer_set_sha256_view")).toString("hex");
if (onChainKeyHash !== proof.signerSetSha256) throw new Error("governor signer set hash != demo set");
log("governor signer_set_sha256 verified", onChainKeyHash);

// --- register templates + create fleets from them (quorum 2-of-3) ---
let nonce = 0;
const quorum = (cmd, ...rest) => approvalsVal([0,1].map(i=>[
  i, Buffer.from(signer([cmd, `.local/demo-${"abc"[i]}-seed.hex`, governor, ...rest, String(nonce)]), "hex")]));
for (const tag of ["vaults", "payments"]) {
  const tpl = `${tag}-v1`;
  const { hash: th, value: tn } = await call(governor, "register_template", `register template ${tpl}`,
    strVal(tpl), bytesVal(wasm.testudo_fleet_v1.hash), u64Val(nonce), quorum("sign-template", tpl, v1Hex));
  proof.txs[`register_template_${tpl}`] = th; nonce = Number(tn);
  const { hash: h, value } = await call(governor, "create_fleet_from_template", `create fleet ${tag} from ${tpl}`,
    strVal(tag), strVal(tpl), u64Val(nonce),
    approvalsVal([0,1].map(i=>[i, Buffer.from(signer(["sign-from-template", `.local/demo-${"abc"[i]}-seed.hex`, governor, tag, tpl, v1Hex, String(nonce)]), "hex")])));
  proof.txs[`create_fleet_${tag}`] = h; nonce = Number(value);
  proof.fleets[tag] = { instances: [], template: tpl };
  log(`fleet ${tag} created from template at v1, next nonce`, nonce);
}

// --- deploy instances (admin-gated) + increment once each ---
const plan = { vaults: ["vault-0", "vault-1", "vault-2"], payments: ["pay-0", "pay-1"] };
for (const [tag, names] of Object.entries(plan)) {
  for (const [i, name] of names.entries()) {
    const salt = hash(Buffer.from(`testudo-demo-${tag}-${i}-${governor}`));
    const { hash: h, value: addr } = await call(
      governor, "deploy_fleet", `deploy ${name}`,
      strVal(tag), bytesVal(salt), strVal(name), u64Val(100 + i),
    );
    proof.txs[`deploy_${name}`] = h;
    const { hash: ih } = await call(addr, "increment", `increment ${name}`);
    proof.txs[`increment_${name}`] = ih;
    const state = {
      contractId: addr, name,
      version: await read(addr, "version"),
      counter: Number(await read(addr, "counter")),
    };
    if (state.version !== 1) throw new Error(`${name} not v1`);
    if (state.counter !== 101 + i) throw new Error(`${name} counter ${state.counter} != ${101 + i}`);
    proof.fleets[tag].instances.push(state);
    log(name, addr, state);
  }
}

// --- final assertions: console-ready state ---
proof.nonce = Number(await read(governor, "nonce"));
if (proof.nonce !== 4) throw new Error(`expected nonce 4, got ${proof.nonce}`);
proof.fleetTags = await read(governor, "fleets");
for (const tag of ["vaults", "payments"]) {
  const cur = Buffer.from(await read(governor, "current_wasm", strVal(tag))).toString("hex");
  if (cur !== v1Hex) throw new Error(`${tag} current_wasm != v1`);
  proof.fleets[tag].currentWasm = cur;
}
proof.v2WasmHash = wasm.testudo_fleet_v2.hash.toString("hex");
log("READY: governor", governor, "nonce", proof.nonce, "fleets", proof.fleetTags, "all v1");
writeFileSync(".local/demo-proof.json", JSON.stringify(proof, null, 2));
log("wrote .local/demo-proof.json");
