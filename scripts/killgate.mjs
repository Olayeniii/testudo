// SUPERSEDED ABI (single-key governor): historical proof driver, will not run against quorum governor. See scripts/quorum.mjs + demo-fleet.mjs.
// Testudo kill-gate driver (Stellar TESTNET only).
//
// Flow: upload fleet v1/v2 + governor Wasm -> deploy governor (owns the
// CAP-85 reference "fleet", initially pointing at v1, ML-DSA-65 pubkey
// stored) -> deploy 5 fleet instances against ExternalRef(governor,
// "fleet") -> prove version=1 + state -> attempt upgrade signed by the
// classic admin key but with a WRONG ML-DSA key's approval (must fail
// on-chain) -> upgrade with the real ML-DSA-65 approval (one write
// flips all 5) -> prove version=2, state intact, v2-only function
// live, replay rejected.
//
// Why Node instead of stellar CLI: the CLI's HTTP client cannot use
// this environment's egress proxy (instant "client error (Connect)");
// Node fetch honours it (NODE_USE_ENV_PROXY=1). Same RPC either way.
//
// Secrets stay in .local/ (gitignored): deployer classic secret,
// ML-DSA seed. This script prints only public IDs and tx hashes.
import {
  Keypair, Networks, TransactionBuilder, Operation, rpc, xdr,
  nativeToScVal, scValToNative, Address, Contract, hash, StrKey,
} from "@stellar/stellar-sdk";
import { readFileSync, writeFileSync, existsSync, chmodSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";

const RPC = "https://soroban-testnet.stellar.org";
const server = new rpc.Server(RPC);
const TAG = "fleet";
const FLEET_SIZE = 5;
const proof = { network: "testnet", tag: TAG, txs: {}, fleet: [] };
const log = (...a) => console.log(...a);

// --- keys (local only) ---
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
  log("friendbot tx", body.hash);
}
proof.deployer = deployer.publicKey();
log("deployer (classic admin)", deployer.publicKey());

if (!existsSync(".local/pq-seed.hex")) {
  execFileSync("./target/release/pq-signer", ["keygen", ".local/pq-seed.hex"]);
}
const pqPubkeyHex = execFileSync("./target/release/pq-signer", ["pubkey", ".local/pq-seed.hex"], { encoding: "utf8" }).trim();
proof.pqPubkeySha256 = createHash("sha256").update(Buffer.from(pqPubkeyHex, "hex")).digest("hex");
log("ML-DSA-65 pubkey sha256", proof.pqPubkeySha256);

// --- tx helpers ---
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
  log(label, result.status, hashHex);
  return result;
}
async function submit(op, label) {
  const tx = await buildTx(op);
  const prepared = await server.prepareTransaction(tx);
  prepared.sign(deployer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") throw new Error(`${label} send error: ${JSON.stringify(sent).slice(0, 400)}`);
  const result = await poll(sent.hash, label);
  if (result.status !== "SUCCESS") throw new Error(`${label} failed on-chain: ${result.status}`);
  return { hash: sent.hash, result };
}
async function simulate(op) {
  const tx = await buildTx(op);
  return server.simulateTransaction(tx);
}
async function read(contractId, fn, ...args) {
  const sim = await simulate(new Contract(contractId).call(fn, ...args));
  if (rpc.Api.isSimulationError(sim)) throw new Error(`read ${fn} sim error: ${sim.error}`);
  return scValToNative(sim.result.retval);
}
async function call(contractId, fn, label, ...args) {
  const { hash: h, result } = await submit(new Contract(contractId).call(fn, ...args), label);
  return { hash: h, value: result.returnValue ? scValToNative(result.returnValue) : null };
}
const bytesVal = (buf) => xdr.ScVal.scvBytes(buf);

// --- upload Wasm ---
const wasm = {};
for (const name of ["testudo_fleet_v1", "testudo_fleet_v2", "testudo_governor"]) {
  const buf = readFileSync(`target/wasm32v1-none/release/${name}.wasm`);
  wasm[name] = { buf, hash: hash(buf) };
  const { hash: h } = await submit(Operation.uploadContractWasm({ wasm: buf }), `upload ${name}`);
  proof.txs[`upload_${name}`] = h;
  proof[`${name}_wasm_hash`] = wasm[name].hash.toString("hex");
  log(name, "wasm hash", proof[`${name}_wasm_hash`]);
}

// --- deploy governor ---
const govSalt = hash(Buffer.from(`testudo-governor-${Date.now()}`));
const { hash: govDeployTx } = await submit(
  Operation.createCustomContract({
    address: new Address(deployer.publicKey()),
    wasmHash: wasm.testudo_governor.hash,
    salt: govSalt,
    constructorArgs: [
      nativeToScVal(deployer.publicKey(), { type: "address" }),
      bytesVal(Buffer.from(pqPubkeyHex, "hex")),
      nativeToScVal(TAG, { type: "string" }),
      bytesVal(wasm.testudo_fleet_v1.hash),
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
log("governor current_wasm", Buffer.from(await read(governor, "current_wasm")).toString("hex"));
log("governor nonce", await read(governor, "nonce"));

// --- deploy fleet against ExternalRef(governor, "fleet") ---
for (let i = 0; i < FLEET_SIZE; i++) {
  const salt = hash(Buffer.from(`testudo-fleet-${i}-${governor}`));
  const { hash: h, value: addr } = await call(
    governor, "deploy_fleet", `deploy fleet ${i}`,
    bytesVal(salt),
    nativeToScVal(`vault-${i}`, { type: "string" }),
    nativeToScVal(BigInt(100 + i), { type: "u64" }),
  );
  proof.txs[`deploy_fleet_${i}`] = h;
  proof.fleet.push({ index: i, contractId: addr, name: `vault-${i}`, initialCounter: 100 + i });
  log(`fleet ${i}`, addr);
}

// --- state + version before flip; increment each once ---
for (const f of proof.fleet) {
  const { hash: h } = await call(f.contractId, "increment", `increment ${f.name}`);
  proof.txs[`increment_${f.index}`] = h;
  f.before = {
    version: await read(f.contractId, "version"),
    name: await read(f.contractId, "name"),
    counter: Number(await read(f.contractId, "counter")),
  };
  log("before", f.name, f.before);
  if (f.before.version !== 1) throw new Error(`${f.name} not v1 before flip`);
  if (f.before.counter !== f.initialCounter + 1) throw new Error(`${f.name} counter wrong before flip`);
}
// v2-only function must not exist yet
{
  const sim = await simulate(new Contract(proof.fleet[0].contractId).call("shield_status"));
  proof.shieldStatusBeforeFlip = rpc.Api.isSimulationError(sim) ? "simulation error (function absent in v1)" : "UNEXPECTED SUCCESS";
  log("shield_status before flip:", proof.shieldStatusBeforeFlip);
}

// --- rejected attempt: classic admin signs, ML-DSA approval from WRONG key ---
if (!existsSync(".local/attacker-seed.hex")) {
  execFileSync("./target/release/pq-signer", ["keygen", ".local/attacker-seed.hex"]);
}
const v2HashHex = wasm.testudo_fleet_v2.hash.toString("hex");
const sign = (seedFile, nonce) =>
  execFileSync("./target/release/pq-signer", ["sign", seedFile, governor, TAG, v2HashHex, String(nonce)], { encoding: "utf8" }).trim();
const validSig = Buffer.from(sign(".local/pq-seed.hex", 0), "hex");
const attackerSig = Buffer.from(sign(".local/attacker-seed.hex", 0), "hex");
log("valid sig bytes", validSig.length, "attacker sig bytes", attackerSig.length);

const upgradeOp = (sig) =>
  new Contract(governor).call(
    "upgrade",
    bytesVal(wasm.testudo_fleet_v2.hash),
    nativeToScVal(0n, { type: "u64" }),
    bytesVal(sig),
  );

// Simulate the valid upgrade to obtain the footprint, then force the
// invalid-approval tx on-chain with that footprint so the rejection
// is a real failed transaction, not just a simulation error.
const validSim = await simulate(upgradeOp(validSig));
if (rpc.Api.isSimulationError(validSim)) throw new Error(`valid upgrade sim failed: ${validSim.error}`);
log("valid upgrade simulation ok, minResourceFee", validSim.minResourceFee);
{
  const account = await server.getAccount(deployer.publicKey());
  const tx = new TransactionBuilder(account, { fee: "5000000", networkPassphrase: Networks.TESTNET })
    .addOperation(upgradeOp(attackerSig))
    .setSorobanData(validSim.transactionData.build())
    .setTimeout(180)
    .build();
  tx.sign(deployer); // classic admin key only — no valid PQ approval
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error(`rejected-attempt send error: ${JSON.stringify(sent).slice(0, 400)}`);
  const result = await poll(sent.hash, "rejected upgrade attempt (wrong ML-DSA key, classic-signed)");
  proof.txs.rejected_upgrade = sent.hash;
  proof.rejectedUpgradeStatus = result.status;
  if (result.status !== "FAILED") throw new Error(`attacker upgrade unexpectedly ${result.status}`);
}
log("nonce after rejected attempt", await read(governor, "nonce"));
for (const f of proof.fleet) {
  const v = await read(f.contractId, "version");
  if (v !== 1) throw new Error(`${f.name} moved despite rejected upgrade`);
}
log("all fleet still v1 after rejected attempt");

// --- valid ML-DSA-65 approval: one write flips the fleet ---
{
  const { hash: h, value } = await call(
    governor, "upgrade", "upgrade fleet to v2 (ML-DSA-65 approval)",
    bytesVal(wasm.testudo_fleet_v2.hash),
    nativeToScVal(0n, { type: "u64" }),
    bytesVal(validSig),
  );
  proof.txs.upgrade = h;
  proof.nonceAfterUpgrade = Number(value);
}
log("governor current_wasm", Buffer.from(await read(governor, "current_wasm")).toString("hex"));
log("governor nonce", await read(governor, "nonce"));

// --- prove flip + state intact ---
for (const f of proof.fleet) {
  f.after = {
    version: await read(f.contractId, "version"),
    name: await read(f.contractId, "name"),
    counter: Number(await read(f.contractId, "counter")),
    shieldStatus: await read(f.contractId, "shield_status"),
  };
  log("after", f.name, f.after);
  if (f.after.version !== 2) throw new Error(`${f.name} not v2 after flip`);
  if (f.after.counter !== f.before.counter) throw new Error(`${f.name} state lost in flip`);
  if (f.after.name !== f.before.name) throw new Error(`${f.name} name changed in flip`);
}
// replay of the same approval must now fail (nonce moved)
{
  const sim = await simulate(upgradeOp(validSig));
  proof.replayAttempt = rpc.Api.isSimulationError(sim) ? `simulation error: ${sim.error}` : "UNEXPECTED SUCCESS";
  log("replay attempt:", proof.replayAttempt);
  if (!rpc.Api.isSimulationError(sim)) throw new Error("replay unexpectedly succeeded");
}

proof.gate = "PASS";
writeFileSync(".local/proof.json", JSON.stringify(proof, null, 2));
log("\nKILL GATE PASS");
log(JSON.stringify(proof, null, 2));
