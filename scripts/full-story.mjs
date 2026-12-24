// SUPERSEDED ABI (single-key governor): historical proof driver, will not run against quorum governor. See scripts/quorum.mjs + demo-fleet.mjs.
// Testudo full-story driver (Stellar TESTNET only).
//
// Exercises the hardened governor end to end on a fresh deployment:
//   deploy governor -> PQ-gated create of TWO fleets ("vaults",
//   "payments") -> deploy instances against each ExternalRef ->
//   rejected upgrade (classic-signed, wrong ML-DSA key, FAILED
//   on-chain) -> valid ML-DSA-65 flip of "vaults" ONLY (payments
//   stays v1: cross-fleet isolation) -> rejected key rotation
//   (attacker key, FAILED on-chain) -> valid rotation signed by the
//   current PQ key -> flip "payments" with the NEW key -> old key
//   rejected on-chain -> permissionless TTL extension (governor
//   reference entry + a fleet instance, TTL read back via RPC) ->
//   replay rejected in simulation.
//
// Why Node instead of stellar CLI: the CLI's HTTP client cannot use
// this environment's egress proxy; Node fetch honours it
// (NODE_USE_ENV_PROXY=1). Same testnet RPC either way.
//
// Secrets stay in .local/ (gitignored, 0600): deployer classic
// secret, ML-DSA seeds (key A, rotated-to key B, attacker). Fresh PQ
// keys are generated each run. This script prints only public IDs
// and tx hashes; proof JSON lands in .local/fullstory-proof.json.
import {
  Keypair, Networks, TransactionBuilder, Operation, rpc, xdr,
  nativeToScVal, scValToNative, Address, Contract, hash, StrKey,
} from "@stellar/stellar-sdk";
import { readFileSync, writeFileSync, existsSync, chmodSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";

const RPC = "https://soroban-testnet.stellar.org";
const server = new rpc.Server(RPC);
const proof = { network: "testnet", txs: {}, fleets: {} };
const log = (...a) => console.log(...a);
const sha256hex = (buf) => createHash("sha256").update(buf).digest("hex");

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

const signer = (args) =>
  execFileSync("./target/release/pq-signer", args, { encoding: "utf8" }).trim();
// Fresh PQ keys each run: A = initial approval key, B = rotated-to,
// attacker = wrong key for rejected attempts.
for (const name of ["a", "b", "attacker"]) {
  signer(["keygen", `.local/fullstory-${name}-seed.hex`]);
}
const pubkeyHex = (name) => signer(["pubkey", `.local/fullstory-${name}-seed.hex`]);
proof.pqPubkeyASha256 = sha256hex(Buffer.from(pubkeyHex("a"), "hex"));
proof.pqPubkeyBSha256 = sha256hex(Buffer.from(pubkeyHex("b"), "hex"));
log("ML-DSA-65 pubkey A sha256", proof.pqPubkeyASha256);
log("ML-DSA-65 pubkey B sha256", proof.pqPubkeyBSha256);

// --- tx helpers (same patterns as scripts/killgate.mjs) ---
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
  return server.simulateTransaction(await buildTx(op));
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
// Force an invalid-approval tx on-chain (real FAILED transaction, not
// just a simulation error) using the footprint from simulating the
// valid variant of the same call.
async function forcedFailure(validOp, invalidOp, label) {
  const validSim = await simulate(validOp);
  if (rpc.Api.isSimulationError(validSim)) throw new Error(`${label}: valid-variant sim failed: ${validSim.error}`);
  const account = await server.getAccount(deployer.publicKey());
  const tx = new TransactionBuilder(account, { fee: "5000000", networkPassphrase: Networks.TESTNET })
    .addOperation(invalidOp)
    .setSorobanData(validSim.transactionData.build())
    .setTimeout(180)
    .build();
  tx.sign(deployer); // classic admin key only — no valid PQ approval
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error(`${label} send error: ${JSON.stringify(sent).slice(0, 400)}`);
  const result = await poll(sent.hash, label);
  if (result.status !== "FAILED") throw new Error(`${label} unexpectedly ${result.status}`);
  return sent.hash;
}
const bytesVal = (buf) => xdr.ScVal.scvBytes(buf);
const strVal = (s) => nativeToScVal(s, { type: "string" });
const u64Val = (n) => nativeToScVal(BigInt(n), { type: "u64" });
const u32Val = (n) => nativeToScVal(n, { type: "u32" });

// TTL read-back for a contract instance entry via RPC ledger entries.
async function instanceTtl(contractId) {
  const key = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(contractId).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent(),
    }),
  );
  const res = await server.getLedgerEntries(key);
  if (!res.entries?.length) throw new Error(`no instance entry for ${contractId}`);
  return { liveUntilLedger: res.entries[0].liveUntilLedgerSeq, latestLedger: res.latestLedger };
}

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
const v1Hex = wasm.testudo_fleet_v1.hash.toString("hex");
const v2Hex = wasm.testudo_fleet_v2.hash.toString("hex");

// --- deploy governor (admin + PQ key A; fleets created after) ---
const govSalt = hash(Buffer.from(`testudo-governor-fullstory-${Date.now()}`));
const { hash: govDeployTx } = await submit(
  Operation.createCustomContract({
    address: new Address(deployer.publicKey()),
    wasmHash: wasm.testudo_governor.hash,
    salt: govSalt,
    constructorArgs: [
      nativeToScVal(deployer.publicKey(), { type: "address" }),
      bytesVal(Buffer.from(pubkeyHex("a"), "hex")),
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
log("governor pq_pubkey_sha256", Buffer.from(await read(governor, "pq_pubkey_sha256")).toString("hex"));
if (Buffer.from(await read(governor, "pq_pubkey_sha256")).toString("hex") !== proof.pqPubkeyASha256)
  throw new Error("governor pubkey hash != key A");

// Signing helpers (payload formats mirrored in tools/pq-signer).
const signCreate = (key, tag, wasmHex, nonce) =>
  Buffer.from(signer(["sign-create", `.local/fullstory-${key}-seed.hex`, governor, tag, wasmHex, String(nonce)]), "hex");
const signUpgrade = (key, tag, wasmHex, nonce) =>
  Buffer.from(signer(["sign", `.local/fullstory-${key}-seed.hex`, governor, tag, wasmHex, String(nonce)]), "hex");
const signRotate = (key, newKey, nonce) =>
  Buffer.from(signer(["sign-rotate", `.local/fullstory-${key}-seed.hex`, governor, `.local/fullstory-${newKey}-seed.hex`, String(nonce)]), "hex");

let nonce = 0;
const expectNonce = async (n, where) => {
  const onChain = Number(await read(governor, "nonce"));
  if (onChain !== n) throw new Error(`nonce ${where}: expected ${n}, on-chain ${onChain}`);
  log(`nonce ${where} =`, onChain);
};

// --- create two fleets, PQ-gated (nonces 0, 1) ---
for (const tag of ["vaults", "payments"]) {
  const { hash: h, value } = await call(
    governor, "create_fleet", `create fleet ${tag} (ML-DSA-65 approval)`,
    strVal(tag), bytesVal(wasm.testudo_fleet_v1.hash), u64Val(nonce),
    bytesVal(signCreate("a", tag, v1Hex, nonce)),
  );
  proof.txs[`create_fleet_${tag}`] = h;
  nonce = Number(value);
  proof.fleets[tag] = { instances: [] };
  log(`fleet ${tag} created, next nonce`, nonce);
}
log("governor fleets", await read(governor, "fleets"));

// --- deploy instances: 3 vaults, 2 payments (classic-admin gated) ---
const plan = { vaults: ["vault-0", "vault-1", "vault-2"], payments: ["pay-0", "pay-1"] };
for (const [tag, names] of Object.entries(plan)) {
  for (const [i, name] of names.entries()) {
    const salt = hash(Buffer.from(`testudo-${tag}-${i}-${governor}`));
    const { hash: h, value: addr } = await call(
      governor, "deploy_fleet", `deploy ${name}`,
      strVal(tag), bytesVal(salt), strVal(name), u64Val(100 + i),
    );
    proof.txs[`deploy_${name}`] = h;
    proof.fleets[tag].instances.push({ contractId: addr, name, initialCounter: 100 + i });
    log(name, addr);
  }
}

// --- state before: increment each once, all v1 ---
for (const [tag, fleet] of Object.entries(proof.fleets)) {
  for (const inst of fleet.instances) {
    const { hash: h } = await call(inst.contractId, "increment", `increment ${inst.name}`);
    proof.txs[`increment_${inst.name}`] = h;
    inst.before = {
      version: await read(inst.contractId, "version"),
      name: await read(inst.contractId, "name"),
      counter: Number(await read(inst.contractId, "counter")),
    };
    log("before", tag, inst.name, inst.before);
    if (inst.before.version !== 1) throw new Error(`${inst.name} not v1 before flip`);
    if (inst.before.counter !== inst.initialCounter + 1) throw new Error(`${inst.name} counter wrong`);
  }
}
const checkFleet = async (tag, version, where) => {
  for (const inst of proof.fleets[tag].instances) {
    const v = await read(inst.contractId, "version");
    const c = Number(await read(inst.contractId, "counter"));
    const n = await read(inst.contractId, "name");
    log(where, tag, inst.name, { version: v, counter: c, name: n });
    if (v !== version) throw new Error(`${inst.name} version ${v} != ${version} ${where}`);
    if (c !== inst.before.counter || n !== inst.before.name)
      throw new Error(`${inst.name} state changed ${where}`);
  }
};

// --- rejected upgrade: classic-signed, wrong ML-DSA key (nonce 2) ---
const upgradeOp = (tag, wasmHash, n, sig) =>
  new Contract(governor).call("upgrade", strVal(tag), bytesVal(wasmHash), u64Val(n), bytesVal(sig));
proof.txs.rejected_upgrade_wrong_key = await forcedFailure(
  upgradeOp("vaults", wasm.testudo_fleet_v2.hash, nonce, signUpgrade("a", "vaults", v2Hex, nonce)),
  upgradeOp("vaults", wasm.testudo_fleet_v2.hash, nonce, signUpgrade("attacker", "vaults", v2Hex, nonce)),
  "rejected upgrade vaults (wrong ML-DSA key, classic-signed)",
);
await expectNonce(nonce, "after rejected upgrade");
await checkFleet("vaults", 1, "after rejected upgrade");
await checkFleet("payments", 1, "after rejected upgrade");

// --- valid flip: vaults only (nonce 2 -> 3); payments isolated ---
{
  const { hash: h, value } = await call(
    governor, "upgrade", "upgrade vaults to v2 (ML-DSA-65 approval, key A)",
    strVal("vaults"), bytesVal(wasm.testudo_fleet_v2.hash), u64Val(nonce),
    bytesVal(signUpgrade("a", "vaults", v2Hex, nonce)),
  );
  proof.txs.upgrade_vaults = h;
  nonce = Number(value);
}
await checkFleet("vaults", 2, "after vaults flip");
await checkFleet("payments", 1, "after vaults flip (isolation)");
for (const inst of proof.fleets.vaults.instances) {
  const s = await read(inst.contractId, "shield_status");
  if (s !== "quantum-governed") throw new Error(`${inst.name} shield_status ${s}`);
}
log("vaults shield_status ok; payments still v1 (cross-fleet isolation proven)");

// --- rejected rotation: attacker tries to rotate to attacker key ---
const rotateOp = (newKey, n, sig) =>
  new Contract(governor).call("rotate_key", bytesVal(Buffer.from(pubkeyHex(newKey), "hex")), u64Val(n), bytesVal(sig), bytesVal(signRotate(newKey, newKey, n)));
proof.txs.rejected_rotate_wrong_key = await forcedFailure(
  rotateOp("b", nonce, signRotate("a", "b", nonce)),
  rotateOp("attacker", nonce, signRotate("attacker", "attacker", nonce)),
  "rejected rotation (attacker key, classic-signed)",
);
await expectNonce(nonce, "after rejected rotation");
if (Buffer.from(await read(governor, "pq_pubkey_sha256")).toString("hex") !== proof.pqPubkeyASha256)
  throw new Error("pubkey changed despite rejected rotation");

// --- valid rotation A -> B, signed by current key A (nonce 3 -> 4) ---
{
  const { hash: h, value } = await call(
    governor, "rotate_key", "rotate approval key A -> B (signed by A)",
    bytesVal(Buffer.from(pubkeyHex("b"), "hex")), u64Val(nonce),
    bytesVal(signRotate("a", "b", nonce)), bytesVal(signRotate("b", "b", nonce)),
  );
  proof.txs.rotate_key_a_to_b = h;
  nonce = Number(value);
}
if (Buffer.from(await read(governor, "pq_pubkey_sha256")).toString("hex") !== proof.pqPubkeyBSha256)
  throw new Error("governor pubkey hash != key B after rotation");
log("governor pq_pubkey_sha256 now key B");

// --- flip payments with NEW key B (nonce 4 -> 5) ---
{
  const { hash: h, value } = await call(
    governor, "upgrade", "upgrade payments to v2 (ML-DSA-65 approval, key B)",
    strVal("payments"), bytesVal(wasm.testudo_fleet_v2.hash), u64Val(nonce),
    bytesVal(signUpgrade("b", "payments", v2Hex, nonce)),
  );
  proof.txs.upgrade_payments_new_key = h;
  nonce = Number(value);
}
await checkFleet("payments", 2, "after payments flip with new key");
await checkFleet("vaults", 2, "after payments flip");

// --- old key A rejected on-chain (nonce 5 attempt) ---
proof.txs.rejected_upgrade_old_key = await forcedFailure(
  upgradeOp("vaults", wasm.testudo_fleet_v1.hash, nonce, signUpgrade("b", "vaults", v1Hex, nonce)),
  upgradeOp("vaults", wasm.testudo_fleet_v1.hash, nonce, signUpgrade("a", "vaults", v1Hex, nonce)),
  "rejected upgrade vaults (old key A after rotation, classic-signed)",
);
await expectNonce(nonce, "after old-key attempt");
await checkFleet("vaults", 2, "after old-key attempt");

// --- permissionless TTL extension ---
const THRESHOLD = 600_000;
const EXTEND_TO = 600_000;
const sample = proof.fleets.vaults.instances[0];
proof.ttl = {
  governorInstanceBefore: await instanceTtl(governor),
  sampleInstanceBefore: await instanceTtl(sample.contractId),
};
log("TTL before", proof.ttl);
{
  const { hash: h } = await call(
    governor, "extend_ttl", "extend_ttl governor reference vaults (permissionless)",
    strVal("vaults"), u32Val(THRESHOLD), u32Val(EXTEND_TO),
  );
  proof.txs.extend_ttl_governor_vaults = h;
}
{
  const { hash: h } = await call(
    sample.contractId, "extend_ttl", `extend_ttl instance ${sample.name} (permissionless)`,
    u32Val(THRESHOLD), u32Val(EXTEND_TO),
  );
  proof.txs.extend_ttl_instance = h;
}
proof.ttl.governorInstanceAfter = await instanceTtl(governor);
proof.ttl.sampleInstanceAfter = await instanceTtl(sample.contractId);
log("TTL after", proof.ttl);
if (proof.ttl.sampleInstanceAfter.liveUntilLedger <= proof.ttl.sampleInstanceBefore.liveUntilLedger)
  throw new Error("sample instance TTL did not increase");
if (proof.ttl.governorInstanceAfter.liveUntilLedger <= proof.ttl.governorInstanceBefore.liveUntilLedger)
  throw new Error("governor instance TTL did not increase");

// --- replay of a spent approval rejected (simulation) ---
{
  const sim = await simulate(
    upgradeOp("payments", wasm.testudo_fleet_v2.hash, nonce - 1, signUpgrade("b", "payments", v2Hex, nonce - 1)),
  );
  proof.replayAttempt = rpc.Api.isSimulationError(sim) ? `simulation error: ${sim.error}` : "UNEXPECTED SUCCESS";
  log("replay attempt:", proof.replayAttempt);
  if (!rpc.Api.isSimulationError(sim)) throw new Error("replay unexpectedly succeeded");
}

proof.finalNonce = nonce;
proof.story = "PASS";
writeFileSync(".local/fullstory-proof.json", JSON.stringify(proof, null, 2));
log("\nFULL STORY PASS");
log(JSON.stringify(proof, null, 2));
