// SUPERSEDED ABI (single-key governor): historical proof driver, will not run against quorum governor. See scripts/quorum.mjs + demo-fleet.mjs.
// Testudo stress/attack driver (Stellar TESTNET only, fresh deploy).
// Attacks the hardened governor live: forced FAILED txs where feasible,
// simulation-rejected where encoding/host prevents landing. Secrets in
// .local/ only; prints public IDs + tx hashes; JSON to .local/stress-proof.json
import { Keypair, Networks, TransactionBuilder, Operation, rpc, xdr, nativeToScVal, scValToNative, Address, Contract, hash, StrKey } from "@stellar/stellar-sdk";
import { readFileSync, writeFileSync, existsSync, chmodSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
const server = new rpc.Server("https://soroban-testnet.stellar.org");
const proof = { network: "testnet", attacks: [], txs: {} };
const log = (...a) => console.log(...a);
const sha = (b) => createHash("sha256").update(b).digest("hex");
let deployer = Keypair.fromSecret(readFileSync(".local/deployer-secret.txt", "utf8").trim());
const signer = (args) => execFileSync("./target/release/pq-signer", args, { encoding: "utf8" }).trim();
for (const n of ["a", "b", "attacker"]) signer(["keygen", `.local/stress-${n}-seed.hex`]);
const pubkeyHex = (n) => signer(["pubkey", `.local/stress-${n}-seed.hex`]);
async function buildTx(op, src = deployer) {
  const account = await server.getAccount(src.publicKey());
  return new TransactionBuilder(account, { fee: "1000000", networkPassphrase: Networks.TESTNET }).addOperation(op).setTimeout(180).build();
}
async function poll(h, label) {
  let r = await server.getTransaction(h);
  while (r.status === "NOT_FOUND") { await new Promise((x) => setTimeout(x, 2000)); r = await server.getTransaction(h); }
  log(label, r.status, h, "ledger", r.ledger); return r;
}
async function submit(op, label) {
  const prepared = await server.prepareTransaction(await buildTx(op));
  prepared.sign(deployer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") throw new Error(`${label} send: ${JSON.stringify(sent).slice(0, 300)}`);
  const r = await poll(sent.hash, label);
  if (r.status !== "SUCCESS") throw new Error(`${label} ${r.status}`);
  return { hash: sent.hash, value: r.returnValue ? scValToNative(r.returnValue) : null };
}
const simulate = async (op, src) => server.simulateTransaction(await buildTx(op, src));
async function read(id, fn, ...args) {
  const sim = await simulate(new Contract(id).call(fn, ...args));
  if (rpc.Api.isSimulationError(sim)) throw new Error(`read ${fn}: ${sim.error}`);
  return scValToNative(sim.result.retval);
}
async function forcedFailure(validOp, invalidOp, label) {
  const validSim = await simulate(validOp);
  if (rpc.Api.isSimulationError(validSim)) throw new Error(`${label}: valid sim failed ${validSim.error}`);
  const account = await server.getAccount(deployer.publicKey());
  const tx = new TransactionBuilder(account, { fee: "5000000", networkPassphrase: Networks.TESTNET })
    .addOperation(invalidOp).setSorobanData(validSim.transactionData.build()).setTimeout(180).build();
  tx.sign(deployer);
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error(`${label} send: ${JSON.stringify(sent).slice(0, 300)}`);
  const r = await poll(sent.hash, label);
  if (r.status !== "FAILED") throw new Error(`${label} unexpectedly ${r.status}`);
  return sent.hash;
}
const bytesVal = (b) => xdr.ScVal.scvBytes(b);
const strVal = (s) => nativeToScVal(s, { type: "string" });
const u64Val = (n) => nativeToScVal(BigInt(n), { type: "u64" });
const u32Val = (n) => nativeToScVal(n, { type: "u32" });
function record(name, verdict, evidence, tx) { proof.attacks.push({ name, verdict, evidence, tx: tx || null }); log("ATTACK", name, verdict, evidence, tx || ""); }

// upload + deploy fresh governor (fixed code)
const wasm = {};
for (const name of ["testudo_fleet_v1", "testudo_fleet_v2", "testudo_governor"]) {
  const buf = readFileSync(`target/wasm32v1-none/release/${name}.wasm`);
  wasm[name] = { buf, hash: hash(buf) };
  proof.txs[`upload_${name}`] = (await submit(Operation.uploadContractWasm({ wasm: buf }), `upload ${name}`)).hash;
  proof[`${name}_wasm_hash`] = wasm[name].hash.toString("hex");
}
const v1 = wasm.testudo_fleet_v1.hash, v2 = wasm.testudo_fleet_v2.hash;
const v1Hex = v1.toString("hex"), v2Hex = v2.toString("hex");
const salt = hash(Buffer.from(`testudo-stress-${Date.now()}`));
proof.txs.deploy_governor = (await submit(Operation.createCustomContract({
  address: new Address(deployer.publicKey()), wasmHash: wasm.testudo_governor.hash, salt,
  constructorArgs: [nativeToScVal(deployer.publicKey(), { type: "address" }), bytesVal(Buffer.from(pubkeyHex("a"), "hex"))],
}), "deploy governor")).hash;
const preimage = xdr.HashIdPreimage.envelopeTypeContractId(new xdr.HashIdPreimageContractId({
  networkId: hash(Buffer.from(Networks.TESTNET)),
  contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
    new xdr.ContractIdPreimageFromAddress({ address: new Address(deployer.publicKey()).toScAddress(), salt })),
}));
const governor = StrKey.encodeContract(hash(preimage.toXDR()));
proof.governor = governor; log("governor", governor);
const signCreate = (k, tag, w, n) => Buffer.from(signer(["sign-create", `.local/stress-${k}-seed.hex`, governor, tag, w, String(n)]), "hex");
const signUpgrade = (k, tag, w, n) => Buffer.from(signer(["sign", `.local/stress-${k}-seed.hex`, governor, tag, w, String(n)]), "hex");
const signRotate = (k, nk, n) => Buffer.from(signer(["sign-rotate", `.local/stress-${k}-seed.hex`, governor, `.local/stress-${nk}-seed.hex`, String(n)]), "hex");
let nonce = 0;
const expectNonce = async (where) => { const n = Number(await read(governor, "nonce")); if (n !== nonce) throw new Error(`nonce ${where} ${n}!=${nonce}`); };
const upgradeOp = (tag, w, n, sig) => new Contract(governor).call("upgrade", strVal(tag), bytesVal(w), u64Val(n), bytesVal(sig));
const createOp = (tag, w, n, sig) => new Contract(governor).call("create_fleet", strVal(tag), bytesVal(w), u64Val(n), bytesVal(sig));
const rotateOp = (nk, n, sig, counter) => new Contract(governor).call("rotate_key", bytesVal(Buffer.from(pubkeyHex(nk), "hex")), u64Val(n), bytesVal(sig), bytesVal(counter ?? signRotate(nk, nk, n)));

// setup fleets vaults+payments, 1 instance each
for (const tag of ["vaults", "payments"]) {
  const r = await submit(createOp(tag, v1, nonce, signCreate("a", tag, v1Hex, nonce)), `create ${tag}`);
  proof.txs[`create_${tag}`] = r.hash; nonce = Number(r.value);
}
proof.instances = {};
for (const tag of ["vaults", "payments"]) {
  const r = await submit(new Contract(governor).call("deploy_fleet", strVal(tag), bytesVal(hash(Buffer.from(`stress-${tag}-${governor}`))), strVal(tag + "-0"), u64Val(100)), `deploy ${tag}-0`);
  proof.instances[tag] = r.value; proof.txs[`deploy_${tag}`] = r.hash;
}
const version = async (tag) => read(proof.instances[tag], "version");

// --- attack battery at nonce 2 ---
const validUpgrade = () => upgradeOp("vaults", v2, nonce, signUpgrade("a", "vaults", v2Hex, nonce));
let tx;
tx = await forcedFailure(validUpgrade(), upgradeOp("vaults", v2, nonce, signUpgrade("attacker", "vaults", v2Hex, nonce)), "attack wrong-key upgrade");
record("wrong_key_upgrade", "PASS rejected on-chain", "FAILED tx, nonce/fleet unchanged", tx); await expectNonce("wrong-key");
tx = await forcedFailure(validUpgrade(), upgradeOp("vaults", v2, nonce, Buffer.alloc(3309)), "attack garbage sig");
record("garbage_signature", "PASS rejected on-chain", "all-zero 3309B sig FAILED", tx); await expectNonce("garbage");
const bitflip = Buffer.from(signUpgrade("a", "vaults", v2Hex, nonce)); bitflip[100] ^= 1;
tx = await forcedFailure(validUpgrade(), upgradeOp("vaults", v2, nonce, bitflip), "attack bitflip sig");
record("bitflipped_signature", "PASS rejected on-chain", "1-bit flip FAILED", tx); await expectNonce("bitflip");
tx = await forcedFailure(upgradeOp("payments", v2, nonce, signUpgrade("a", "payments", v2Hex, nonce)),
  upgradeOp("payments", v2, nonce, signUpgrade("a", "vaults", v2Hex, nonce)), "attack cross-tag reuse");
record("cross_tag_reuse", "PASS rejected on-chain", "vaults approval vs payments FAILED", tx); await expectNonce("cross-tag");
tx = await forcedFailure(validUpgrade(), upgradeOp("vaults", v2, nonce, signCreate("a", "vaults", v2Hex, nonce)), "attack cross-action create->upgrade");
record("cross_action_create_to_upgrade", "PASS rejected on-chain", "create approval FAILED as upgrade", tx);
tx = await forcedFailure(rotateOp("b", nonce, signRotate("a", "b", nonce)),
  rotateOp("b", nonce, signUpgrade("a", "vaults", v2Hex, nonce)), "attack cross-action upgrade->rotate");
record("cross_action_upgrade_to_rotate", "PASS rejected on-chain", "upgrade approval FAILED as rotate", tx);
tx = await forcedFailure(validUpgrade(), upgradeOp("vaults", v2, nonce, signRotate("a", "b", nonce)), "attack cross-action rotate->upgrade");
record("cross_action_rotate_to_upgrade", "PASS rejected on-chain", "rotate approval FAILED as upgrade", tx); await expectNonce("cross-action");
// wasm hash swap: approval for v2, install v1
tx = await forcedFailure(upgradeOp("vaults", v1, nonce, signUpgrade("a", "vaults", v1Hex, nonce)),
  upgradeOp("vaults", v1, nonce, signUpgrade("a", "vaults", v2Hex, nonce)), "attack wasm-hash swap");
record("wasm_hash_swap", "PASS rejected on-chain", "v2 approval cannot install v1", tx); await expectNonce("hash-swap");
// sim-only attacks
async function simAttack(name, op, src) {
  const sim = await simulate(op, src);
  const ok = rpc.Api.isSimulationError(sim);
  record(name, ok ? "PASS rejected in simulation" : "FAIL simulation succeeded", ok ? String(sim.error).slice(0, 220) : "unexpected");
  if (!ok) throw new Error(`${name} sim succeeded`);
  await expectNonce(name);
}
await simAttack("duplicate_tag", createOp("vaults", v1, nonce, signCreate("a", "vaults", v1Hex, nonce)));
await simAttack("unknown_tag_upgrade", upgradeOp("ghost", v2, nonce, signUpgrade("a", "ghost", v2Hex, nonce)));
await simAttack("invalid_tag_empty", createOp("", v1, nonce, signCreate("a", "", v1Hex, nonce)));
await simAttack("invalid_tag_colon", createOp("a:b", v1, nonce, signCreate("a", "a:b", v1Hex, nonce)));
const fakeWasm = Buffer.alloc(32, 42);
await simAttack("nonexistent_wasm_upgrade_valid_sig", upgradeOp("vaults", fakeWasm, nonce, signUpgrade("a", "vaults", fakeWasm.toString("hex"), nonce)));
await simAttack("nonexistent_wasm_create_valid_sig", createOp("newfleet", fakeWasm, nonce, signCreate("a", "newfleet", fakeWasm.toString("hex"), nonce)));
await simAttack("truncated_signature_100B", upgradeOp("vaults", v2, nonce, Buffer.alloc(100)));
await simAttack("oversized_signature_4000B", upgradeOp("vaults", v2, nonce, Buffer.alloc(4000)));
await simAttack("extend_ttl_unknown_tag", new Contract(governor).call("extend_ttl", strVal("ghost"), u32Val(600000), u32Val(600000)));
// deploy_fleet by non-admin (fresh friendbot account, simulation)
let attackerAcct;
if (existsSync(".local/stress-attacker-acct.txt")) attackerAcct = Keypair.fromSecret(readFileSync(".local/stress-attacker-acct.txt", "utf8").trim());
else {
  attackerAcct = Keypair.random();
  writeFileSync(".local/stress-attacker-acct.txt", attackerAcct.secret()); chmodSync(".local/stress-attacker-acct.txt", 0o600);
  const res = await fetch(`https://friendbot.stellar.org?addr=${attackerAcct.publicKey()}`); await res.json();
}
{
  // Simulation records auth entries without enforcing them, so land it:
  // attacker-sourced tx, admin auth entry left unsigned -> must not succeed.
  const op = new Contract(governor).call("deploy_fleet", strVal("vaults"), bytesVal(hash(Buffer.from("evil"))), strVal("evil"), u64Val(0));
  const raw = await buildTx(op, attackerAcct);
  const sim = await server.simulateTransaction(raw);
  const assembled = rpc.assembleTransaction(raw, sim).build();
  assembled.sign(attackerAcct);
  const sent = await server.sendTransaction(assembled);
  let status = sent.status, txh = sent.hash || null;
  if (sent.status !== "ERROR") { const r = await poll(sent.hash, "attack deploy non-admin"); status = r.status; }
  record("deploy_fleet_non_admin", status !== "SUCCESS" ? "PASS rejected on submission" : "FAIL deployed",
    `attacker-sourced deploy_fleet, admin auth unsigned -> ${status}`, txh);
  if (status === "SUCCESS") throw new Error("non-admin deploy succeeded");
  await expectNonce("deploy non-admin");
}
record("nonce_griefing", "PASS", `${proof.attacks.length} failed attacks above, nonce still ${nonce}; valid approval next must land`);
// valid upgrade lands at same nonce (griefing proof) + isolation
{
  const r = await submit(validUpgrade(), "valid upgrade vaults (after griefing)");
  proof.txs.valid_upgrade_vaults = r.hash; nonce = Number(r.value);
}
if ((await version("vaults")) !== 2 || (await version("payments")) !== 1) throw new Error("isolation broken");
record("fleet_isolation", "PASS live", "vaults v2, payments v1 after flip", proof.txs.valid_upgrade_vaults);
// replay spent approval: forced on-chain using next valid footprint
tx = await forcedFailure(upgradeOp("payments", v2, nonce, signUpgrade("a", "payments", v2Hex, nonce)),
  upgradeOp("vaults", v2, nonce - 1, signUpgrade("a", "vaults", v2Hex, nonce - 1)), "attack replay");
record("replay_spent_approval", "PASS rejected on-chain", "replayed nonce FAILED", tx); await expectNonce("replay");
// attacker rotation + garbage-key rotation (no proof of possession)
tx = await forcedFailure(rotateOp("b", nonce, signRotate("a", "b", nonce)),
  rotateOp("attacker", nonce, signRotate("attacker", "attacker", nonce)), "attack attacker rotation");
record("attacker_rotation", "PASS rejected on-chain", "attacker-signed rotation FAILED", tx);
const garbageOp = new Contract(governor).call("rotate_key", bytesVal(Buffer.alloc(1952)), u64Val(nonce),
  bytesVal(signRotate("a", "b", nonce)), bytesVal(signRotate("a", "b", nonce)));
tx = await forcedFailure(rotateOp("b", nonce, signRotate("a", "b", nonce)), garbageOp, "attack garbage-key rotation");
record("garbage_key_rotation_no_possession", "PASS rejected on-chain", "dual-sig fix: garbage key cannot countersign", tx); await expectNonce("rotation attacks");
// valid rotation A->B dual-signed, old key dead, new key flips payments
{
  const r = await submit(rotateOp("b", nonce, signRotate("a", "b", nonce)), "valid rotation A->B dual-signed");
  proof.txs.rotate_a_b = r.hash; nonce = Number(r.value);
}
tx = await forcedFailure(upgradeOp("payments", v2, nonce, signUpgrade("b", "payments", v2Hex, nonce)),
  upgradeOp("payments", v2, nonce, signUpgrade("a", "payments", v2Hex, nonce)), "attack old key after rotation");
record("old_key_after_rotation", "PASS rejected on-chain", "old key A FAILED post-rotation", tx); await expectNonce("old-key");
{
  const r = await submit(upgradeOp("payments", v2, nonce, signUpgrade("b", "payments", v2Hex, nonce)), "valid upgrade payments key B");
  proof.txs.valid_upgrade_payments_b = r.hash; nonce = Number(r.value);
}
if ((await version("payments")) !== 2) throw new Error("payments not v2");
record("new_key_works", "PASS live", "key B flipped payments to v2", proof.txs.valid_upgrade_payments_b);
// TTL live
{
  const r = await submit(new Contract(governor).call("extend_ttl", strVal("vaults"), u32Val(600000), u32Val(600000)), "extend_ttl vaults");
  proof.txs.extend_ttl = r.hash;
  record("ttl_extension_permissionless", "PASS live", "extend_ttl succeeded; expiry itself not waited out (untested live)", r.hash);
}
proof.finalNonce = nonce; proof.result = "PASS";
writeFileSync(".local/stress-proof.json", JSON.stringify(proof, null, 2));
log("\nSTRESS PASS final nonce", nonce);
log(JSON.stringify(proof, null, 2));
