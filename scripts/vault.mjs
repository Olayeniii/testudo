// Testudo example-vault proof (TESTNET, fresh deploy).
// A thin real vault (SAC token deposits/withdrawals, per-user
// balances) deployed against the governor's CAP-85 reference.
// Wrong-key and single-signer upgrades fail on-chain, a 2-of-3
// ML-DSA-65 quorum flips both vaults v1 -> v2 (pause switch) in
// one write with balances intact, replay fails. Secrets .local only.
import { Keypair, Networks, TransactionBuilder, Operation, rpc, xdr, nativeToScVal, scValToNative, Address, Contract, hash, StrKey, Asset } from "@stellar/stellar-sdk";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";

const server = new rpc.Server("https://soroban-testnet.stellar.org");
const proof = { network: "testnet", checks: [], txs: {}, vaults: [] };
const log = (...a) => console.log(...a);
const signer = (args) => execFileSync("./target/release/pq-signer", args, { encoding: "utf8" }).trim();

async function funded(name) {
  const path = `.local/vault-${name}-secret.txt`;
  let kp;
  if (existsSync(path)) kp = Keypair.fromSecret(readFileSync(path, "utf8").trim());
  else {
    kp = Keypair.random();
    writeFileSync(path, kp.secret(), { mode: 0o600 });
    const r = await fetch(`https://friendbot.stellar.org?addr=${kp.publicKey()}`);
    if (!r.ok) throw new Error(`friendbot ${name} ${r.status}`);
  }
  return kp;
}
const deployer = await funded("deployer");
const user2 = await funded("user2");
proof.deployer = deployer.publicKey();
proof.user2 = user2.publicKey();
for (const n of ["a", "b", "c", "attacker"]) signer(["keygen", `.local/vault-${n}-seed.hex`]);
const pub = (n) => signer(["pubkey", `.local/vault-${n}-seed.hex`]);

async function buildTx(op, kp = deployer) {
  const a = await server.getAccount(kp.publicKey());
  return new TransactionBuilder(a, { fee: "1000000", networkPassphrase: Networks.TESTNET })
    .addOperation(op).setTimeout(180).build();
}
async function poll(h, label) {
  let r = await server.getTransaction(h), tries = 0;
  while (r.status === "NOT_FOUND") {
    if (++tries > 45) throw new Error(`poll timeout ${label} ${h}`);
    await new Promise((x) => setTimeout(x, 2000));
    r = await server.getTransaction(h);
  }
  log(label, r.status, h, "ledger", r.ledger);
  return r;
}
async function submit(op, label, kp = deployer) {
  const p = await server.prepareTransaction(await buildTx(op, kp));
  p.sign(kp);
  const s = await server.sendTransaction(p);
  if (s.status === "ERROR") throw new Error(`${label} ${JSON.stringify(s).slice(0, 300)}`);
  const r = await poll(s.hash, label);
  if (r.status !== "SUCCESS") throw new Error(`${label} ${r.status}`);
  return { hash: s.hash, value: r.returnValue ? scValToNative(r.returnValue) : null };
}
const simulate = async (op, kp = deployer) => server.simulateTransaction(await buildTx(op, kp));
async function read(id, fn, ...args) {
  const sim = await simulate(new Contract(id).call(fn, ...args));
  if (rpc.Api.isSimulationError(sim)) throw new Error(`read ${fn}: ${sim.error}`);
  return scValToNative(sim.result.retval);
}
async function forcedFailure(validOp, invalidOp, label) {
  const sim = await simulate(validOp);
  if (rpc.Api.isSimulationError(sim)) throw new Error(`${label} valid sim ${sim.error}`);
  const a = await server.getAccount(deployer.publicKey());
  const tx = new TransactionBuilder(a, { fee: "5000000", networkPassphrase: Networks.TESTNET })
    .addOperation(invalidOp).setSorobanData(sim.transactionData.build()).setTimeout(180).build();
  tx.sign(deployer);
  const s = await server.sendTransaction(tx);
  if (s.status === "ERROR") throw new Error(`${label} send ${JSON.stringify(s).slice(0, 300)}`);
  const r = await poll(s.hash, label);
  if (r.status !== "FAILED") throw new Error(`${label} unexpectedly ${r.status}`);
  return s.hash;
}
const bytesVal = (b) => xdr.ScVal.scvBytes(b);
const strVal = (s) => nativeToScVal(s, { type: "string" });
const u64Val = (n) => nativeToScVal(BigInt(n), { type: "u64" });
const i128Val = (n) => nativeToScVal(BigInt(n), { type: "i128" });
const addrVal = (a) => nativeToScVal(a, { type: "address" });
const approvalVal = (i, sig) => xdr.ScVal.scvMap([
  new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("signature"), val: bytesVal(sig) }),
  new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("signer_index"), val: xdr.ScVal.scvU32(i) }),
]);
const approvalsVal = (pairs) => xdr.ScVal.scvVec(pairs.map(([i, s]) => approvalVal(i, s)));
function record(name, verdict, evidence, tx) {
  proof.checks.push({ name, verdict, evidence, tx: tx || null });
  log("CHECK", name, verdict, evidence, tx || "");
}
const XLM = 10_000_000n;
const token = Asset.native().contractId(Networks.TESTNET);
proof.token = token;

// upload wasm
const wasm = {};
for (const [key, file] of [["governor", "testudo_governor"], ["vault_v1", "testudo_vault_v1"], ["vault_v2", "testudo_vault_v2"]]) {
  const buf = readFileSync(`target/wasm32v1-none/release/${file}.wasm`);
  wasm[key] = { buf, hash: hash(buf) };
  proof.txs[`upload_${key}`] = (await submit(Operation.uploadContractWasm({ wasm: buf }), `upload ${key}`)).hash;
  proof[`${key}_wasm_hash`] = wasm[key].hash.toString("hex");
}
const v1 = wasm.vault_v1.hash, v2 = wasm.vault_v2.hash;
const v1Hex = v1.toString("hex"), v2Hex = v2.toString("hex");

// deploy governor 2-of-3
const salt = hash(Buffer.from(`testudo-vault-${Date.now()}`));
proof.txs.deploy_governor = (await submit(Operation.createCustomContract({
  address: new Address(deployer.publicKey()), wasmHash: wasm.governor.hash, salt,
  constructorArgs: [addrVal(deployer.publicKey()),
    xdr.ScVal.scvVec(["a", "b", "c"].map((n) => bytesVal(Buffer.from(pub(n), "hex")))),
    xdr.ScVal.scvU32(2)],
}), "deploy governor 2-of-3")).hash;
const pre = xdr.HashIdPreimage.envelopeTypeContractId(new xdr.HashIdPreimageContractId({
  networkId: hash(Buffer.from(Networks.TESTNET)),
  contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
    new xdr.ContractIdPreimageFromAddress({ address: new Address(deployer.publicKey()).toScAddress(), salt })),
}));
const governor = StrKey.encodeContract(hash(pre.toXDR()));
proof.governor = governor;
log("governor", governor);
if (Number(await read(governor, "threshold")) !== 2) throw new Error("threshold wrong");

let nonce = 0;
const S = (cmd, name, tag, wasmHex, n = nonce) =>
  Buffer.from(signer([cmd, `.local/vault-${name}-seed.hex`, governor, tag, wasmHex, String(n)]), "hex");
const TAG = "vault-example";

// create fleet at vault v1 (nonce 0)
{
  const ap = approvalsVal([[0, S("sign-create", "a", TAG, v1Hex)], [1, S("sign-create", "b", TAG, v1Hex)]]);
  const r = await submit(new Contract(governor).call("create_fleet", strVal(TAG), bytesVal(v1), u64Val(nonce), ap), "create vault fleet");
  proof.txs.create_fleet = r.hash; nonce = Number(r.value);
}

// deploy two vault instances against the reference
for (const name of ["vault-a", "vault-b"]) {
  const r = await submit(Operation.createCustomContract({
    address: new Address(deployer.publicKey()),
    externalRef: { owner: governor, tag: TAG },
    salt: hash(Buffer.from(`vault-${name}-${governor}`)),
    constructorArgs: [addrVal(deployer.publicKey()), addrVal(token), strVal(name)],
  }), `deploy ${name}`);
  proof.txs[`deploy_${name}`] = r.hash;
  proof.vaults.push({ name, contractId: r.value });
}
const [A, B] = proof.vaults.map((v) => v.contractId);
for (const v of proof.vaults) {
  if (Number(await read(v.contractId, "version")) !== 1) throw new Error(`${v.name} not v1`);
}

// real deposits / withdrawal (native XLM SAC)
proof.txs.deposit_a_deployer = (await submit(new Contract(A).call("deposit", addrVal(deployer.publicKey()), i128Val(25n * XLM)), "deposit A 25 XLM")).hash;
proof.txs.deposit_a_user2 = (await submit(new Contract(A).call("deposit", addrVal(user2.publicKey()), i128Val(10n * XLM)), "deposit A user2 10 XLM", user2)).hash;
proof.txs.withdraw_a_deployer = (await submit(new Contract(A).call("withdraw", addrVal(deployer.publicKey()), i128Val(5n * XLM)), "withdraw A 5 XLM")).hash;
proof.txs.deposit_b_deployer = (await submit(new Contract(B).call("deposit", addrVal(deployer.publicKey()), i128Val(7n * XLM)), "deposit B 7 XLM")).hash;
const bal = async (id, who) => BigInt(await read(id, "balance", addrVal(who)));
const tot = async (id) => BigInt(await read(id, "total"));
const before = {
  aDeployer: await bal(A, deployer.publicKey()), aUser2: await bal(A, user2.publicKey()),
  aTotal: await tot(A), bDeployer: await bal(B, deployer.publicKey()), bTotal: await tot(B),
};
log("before", JSON.stringify(before, (_, x) => typeof x === "bigint" ? x.toString() : x));
if (before.aDeployer !== 20n * XLM || before.aUser2 !== 10n * XLM || before.aTotal !== 30n * XLM ||
    before.bDeployer !== 7n * XLM || before.bTotal !== 7n * XLM) throw new Error("balances wrong pre-flip");
record("real_balances_v1", "PASS live", "A: deployer 20 + user2 10 = 30 XLM, B: 7 XLM, after deposit/withdraw txs");

// attacks: wrong key, single signer
const upgradeOp = (w, n, ap) => new Contract(governor).call("upgrade", strVal(TAG), bytesVal(w), u64Val(n), ap);
const validUpgrade = () => upgradeOp(v2, nonce, approvalsVal([[1, S("sign", "b", TAG, v2Hex)], [2, S("sign", "c", TAG, v2Hex)]]));
let tx = await forcedFailure(validUpgrade(),
  upgradeOp(v2, nonce, approvalsVal([[0, S("sign", "attacker", TAG, v2Hex)], [1, S("sign", "b", TAG, v2Hex)]])),
  "attack wrong-key upgrade");
record("wrong_key_upgrade", "PASS rejected on-chain", "attacker claiming index 0 FAILED", tx);
tx = await forcedFailure(validUpgrade(),
  upgradeOp(v2, nonce, approvalsVal([[1, S("sign", "b", TAG, v2Hex)]])),
  "attack single-signer upgrade");
record("single_signer_upgrade", "PASS rejected on-chain", "1 of 2 required FAILED", tx);
if (Number(await read(governor, "nonce")) !== nonce) throw new Error("nonce moved by attacks");
for (const v of proof.vaults) if (Number(await read(v.contractId, "version")) !== 1) throw new Error("vault moved by attack");

// quorum flip b+c, one write, both vaults
const spentNonce = nonce;
{
  const r = await submit(validUpgrade(), "quorum flip vaults b+c");
  proof.txs.upgrade_quorum = r.hash; nonce = Number(r.value);
}
const after = {
  aDeployer: await bal(A, deployer.publicKey()), aUser2: await bal(A, user2.publicKey()),
  aTotal: await tot(A), bDeployer: await bal(B, deployer.publicKey()), bTotal: await tot(B),
};
for (const v of proof.vaults) {
  v.versionAfter = Number(await read(v.contractId, "version"));
  v.shieldStatus = await read(v.contractId, "shield_status");
  v.pausedAfter = await read(v.contractId, "paused");
  if (v.versionAfter !== 2 || v.shieldStatus !== "quantum-governed" || v.pausedAfter !== false)
    throw new Error(`${v.name} not clean v2`);
}
if (JSON.stringify(after, (_, x) => typeof x === "bigint" ? x.toString() : x) !==
    JSON.stringify(before, (_, x) => typeof x === "bigint" ? x.toString() : x))
  throw new Error("balances changed across flip");
record("quorum_flip_state_intact", "PASS live",
  "both vaults v2 quantum-governed, balances/total identical (A 30 XLM, B 7 XLM)", proof.txs.upgrade_quorum);

// v2 pause switch works, balances readable while paused
proof.txs.pause_a = (await submit(new Contract(A).call("set_paused", xdr.ScVal.scvBool(true)), "pause A")).hash;
const simPaused = await simulate(new Contract(A).call("deposit", addrVal(deployer.publicKey()), i128Val(XLM)));
if (!rpc.Api.isSimulationError(simPaused)) throw new Error("paused deposit simulated ok");
record("v2_pause_blocks_deposit", "PASS simulation rejected", String(simPaused.error).slice(0, 160));
if (await bal(A, deployer.publicKey()) !== 20n * XLM) throw new Error("balance unreadable while paused");
proof.txs.unpause_a = (await submit(new Contract(A).call("set_paused", xdr.ScVal.scvBool(false)), "unpause A")).hash;
proof.txs.withdraw_a_v2 = (await submit(new Contract(A).call("withdraw", addrVal(deployer.publicKey()), i128Val(20n * XLM)), "withdraw A 20 XLM on v2")).hash;
if (await bal(A, deployer.publicKey()) !== 0n || await tot(A) !== 10n * XLM) throw new Error("v2 withdraw wrong");
record("v2_withdraw_works", "PASS live", "deployer withdrew remaining 20 XLM on v2, A total 10 XLM (user2)", proof.txs.withdraw_a_v2);

// replay spent quorum
tx = await forcedFailure(upgradeOp(v1, nonce, approvalsVal([[0, S("sign", "a", TAG, v1Hex)], [1, S("sign", "b", TAG, v1Hex)]])),
  upgradeOp(v2, spentNonce, approvalsVal([[1, S("sign", "b", TAG, v2Hex, spentNonce)], [2, S("sign", "c", TAG, v2Hex, spentNonce)]])),
  "attack replay spent quorum");
record("replay_spent_quorum", "PASS rejected on-chain", "spent nonce quorum FAILED", tx);

proof.finalNonce = nonce;
proof.balancesBefore = Object.fromEntries(Object.entries(before).map(([k, x]) => [k, x.toString()]));
proof.balancesAfterFlip = Object.fromEntries(Object.entries(after).map(([k, x]) => [k, x.toString()]));
proof.result = "PASS";
writeFileSync(".local/vault-proof.json", JSON.stringify(proof, null, 2));
log("\nVAULT PASS governor", governor, "vaults", A, B, "final nonce", nonce);
log(JSON.stringify(proof, null, 2));
