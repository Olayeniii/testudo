// Testudo TTL check (Stellar TESTNET, read-only unless --extend).
// Reads liveUntilLedgerSeq for demo governor + fleet instances and Wasm
// code entries via RPC getLedgerEntries. With --extend, permissionlessly
// extends governor reference/instance (per tag) and each fleet instance
// whose remaining TTL is below the threshold, using the deployer account
// in .local/ only as fee payer (extend_ttl needs no auth).
import { Keypair, Networks, TransactionBuilder, rpc, xdr, nativeToScVal, Address, Contract } from "@stellar/stellar-sdk";
import { readFileSync, writeFileSync } from "node:fs";
const server = new rpc.Server("https://soroban-testnet.stellar.org");
const EXTEND = process.argv.includes("--extend");
const THRESHOLD = 600_000, EXTEND_TO = 600_000;
const GOVERNOR = "CCYTB3YFMGND2R7G27PS34RXPCQVDOQ4FYGAT4W3OTWRFGUII73NYWF7";
const FLEETS = {
  vaults: ["CBUKWKNBAUS52FRUYBWCRIRSO56AZ5SIT5DPQOQNXLQPH7QSUHKPPAAK",
           "CBGLTOE2H76TLJGU4DP2RZCCMLMGB4ALCTHPQ6W7TTY2Z6TG34DUOOGR",
           "CA6JHL22RJB7FEKV3ML35AEEMSMKTO3PFILKREREMDL2EUK4IIO2F2WM"],
  payments: ["CBIQAOHZPE2KSVWXYVLEYIE3IEA3WYAJ4PFVLGX6RDCGQVKNFOCY4FSZ",
             "CA3FXLMCLW4AHXEBVD5UNVSTSHIEN3SJDNOW7YWCROXAOED5TTJIH46T"],
};
const WASM = {
  governor: "8df8a9814cba1727efb6fc218244ce455714997c185fc7f9cde12bc9a7b26855",
  fleet_v1: "d001e8f99fd9da8ba864a4ca26aebbc13bbe6e101e08aa38ae60e2c77183c2df",
  fleet_v2: "dc0d3190be2a8544bb06670fe65f4de91df28adba79d0b39cfdf1335275b98a1",
};
const instanceKey = (id) => xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
  contract: new Address(id).toScAddress(),
  key: xdr.ScVal.scvLedgerKeyContractInstance(),
  durability: xdr.ContractDataDurability.persistent(),
}));
const codeKey = (hex) => xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: Buffer.from(hex, "hex") }));
async function ttlOf(key) {
  const res = await server.getLedgerEntries(key);
  if (!res.entries?.length) return { liveUntil: null, latest: res.latestLedger };
  return { liveUntil: res.entries[0].liveUntilLedgerSeq, latest: res.latestLedger };
}
const report = { network: "testnet", governor: GOVERNOR, extend: EXTEND, entries: {}, txs: {} };
async function snapshot(label) {
  const out = {};
  out.governor_instance = await ttlOf(instanceKey(GOVERNOR));
  for (const [tag, ids] of Object.entries(FLEETS))
    for (let i = 0; i < ids.length; i++) out[`${tag}[${i}]_instance`] = await ttlOf(instanceKey(ids[i]));
  for (const [name, hex] of Object.entries(WASM)) out[`wasm_${name}`] = await ttlOf(codeKey(hex));
  for (const [k, v] of Object.entries(out))
    console.log(label, k, "liveUntil", v.liveUntil, "latest", v.latest,
      "remaining", v.liveUntil == null ? "MISSING/ARCHIVED" : v.liveUntil - v.latest);
  return out;
}
report.before = await snapshot("BEFORE");
if (EXTEND) {
  const payer = Keypair.fromSecret(readFileSync(".local/deployer-secret.txt", "utf8").trim());
  async function submit(op, label) {
    const account = await server.getAccount(payer.publicKey());
    const tx = new TransactionBuilder(account, { fee: "1000000", networkPassphrase: Networks.TESTNET })
      .addOperation(op).setTimeout(180).build();
    const prepared = await server.prepareTransaction(tx);
    prepared.sign(payer);
    const sent = await server.sendTransaction(prepared);
    if (sent.status === "ERROR") throw new Error(`${label}: ${JSON.stringify(sent).slice(0, 300)}`);
    let r = await server.getTransaction(sent.hash);
    while (r.status === "NOT_FOUND") { await new Promise((x) => setTimeout(x, 2000)); r = await server.getTransaction(sent.hash); }
    console.log(label, r.status, sent.hash, "ledger", r.ledger);
    if (r.status !== "SUCCESS") throw new Error(`${label} ${r.status}`);
    return sent.hash;
  }
  const u32 = (n) => nativeToScVal(n, { type: "u32" });
  const str = (s) => nativeToScVal(s, { type: "string" });
  // Governor extend_ttl(tag) extends BOTH the executable reference for
  // that tag and the governor instance entry.
  for (const tag of Object.keys(FLEETS))
    report.txs[`extend_governor_${tag}`] =
      await submit(new Contract(GOVERNOR).call("extend_ttl", str(tag), u32(THRESHOLD), u32(EXTEND_TO)), `extend governor ${tag}`);
  for (const [tag, ids] of Object.entries(FLEETS))
    for (let i = 0; i < ids.length; i++)
      report.txs[`extend_${tag}_${i}`] =
        await submit(new Contract(ids[i]).call("extend_ttl", u32(THRESHOLD), u32(EXTEND_TO)), `extend ${tag}[${i}]`);
  report.after = await snapshot("AFTER");
}
writeFileSync(".local/ttl-proof.json", JSON.stringify(report, null, 2));
console.log("wrote .local/ttl-proof.json");
