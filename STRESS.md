# Testudo stress / attack lane — 2026-12-23

Local only, NOT pushed. Unit tests + fresh live testnet deployment of the
fixed governor. Explorer: https://stellar.expert/explorer/testnet/tx/<hash>

- Stress governor (fixed code): `CCHN3LX2A23USZZI7GMPUHS35B6JP4JZWQ6USOQB3IJLP4YL6ZOFROZ3`
- Governor Wasm hash: `8df8a9814cba1727efb6fc218244ce455714997c185fc7f9cde12bc9a7b26855` (changed by fixes below;
  full-story governor `CBXIJWXYB3FSBZ4MZ2RHG44TR4K3CGDTOXLWAOHKF3XSAGW4RFTAX5EY`
  runs the pre-fix Wasm — redeploy needed before submission to ship fixes)
- Instances: vaults `CBXZBEGT5EBLLQTOICAQXCQ2SSB44BAOVKBEBOJ7P2E34GQ3ZTGSAWKN`, payments `CBKW3B3AXCR6TR44F2RCVVIQL46HGUISAAD2HV3KZNTUIIWWH67P4TJR`
- Unit tests: **21/21** (`cargo test -p testudo-governor`; was 12, +9 stress tests)
- Live driver: `scripts/stress.mjs` (~2.2 min), final nonce 5, result **PASS**
- Labels: "rejected on-chain" = real FAILED testnet tx; "rejected in
  simulation" = RPC simulation error, tx not landed; unit-proven noted separately.

## Breaks found and fixed (local, re-attacked live)

1. **Rotation to garbage key bricked the governor** (unit-proven pre-fix:
   current key signing rotation to an all-zero pubkey succeeded; no key
   could ever approve again). Attacker cannot trigger this alone — it
   needs a current-key signature — but a typo'd/compromised-signer
   rotation was unrecoverable. **Fix:** `rotate_key` now requires a
   second ML-DSA-65 countersignature by the NEW key over the same
   payload (proof of possession). ABI change: extra
   `new_key_signature` argument; `scripts/full-story.mjs` updated.
   Re-attack: garbage-key rotation FAILED on-chain
   (`8e7e34cc32c1b977dc35f1995495711770c08b1f1352fdfb37f46ba5c7bc9c94`),
   valid dual-signed A->B rotation succeeded
   (`82d43bfee4f0a17059b782c1121e2d09d7d51f3a88c6a9dbd63a1c7264df089d`).
2. **Empty / colon-containing fleet tags were accepted** (unit-proven
   pre-fix; only with a valid PQ signature, and payload length-binding
   means no cross-tag signature ambiguity — total payload length fixes
   tag length given fixed 32-byte Wasm + nonce suffix). **Fix:**
   `create_fleet` rejects empty, >64-byte, or ':'-containing tags with
   new `GovernorError::InvalidTag = 4`. Re-attack: both rejected in
   simulation with `Error(Contract, #4)`.

No attacker-only break found: every unauthenticated/wrong-key/replay/
reuse attack was rejected and the nonce never moved on failure.

## Live attack results

| Attack | Verdict | Evidence | Tx |
|---|---|---|---|
| wrong_key_upgrade | PASS rejected on-chain | FAILED tx, nonce/fleet unchanged | `ae81d8125255cfe43eb0dc262e8098ffc672b8cbf5ff321f1ca26f5ffaf1bf6b` |
| garbage_signature | PASS rejected on-chain | all-zero 3309B sig FAILED | `c72aa0d0b2765373813a3733832a9fb62231651b5c1ba60b274251cc0698196b` |
| bitflipped_signature | PASS rejected on-chain | 1-bit flip FAILED | `20a3d874aec87bfcb475651f534617c60436f0ac0c3f983e786be559668e867b` |
| cross_tag_reuse | PASS rejected on-chain | vaults approval vs payments FAILED | `ce781ebdfb068b7acc192ca9fbf9e96d96234dc347510781d104dd7c859892b4` |
| cross_action_create_to_upgrade | PASS rejected on-chain | create approval FAILED as upgrade | `08c22900cf941ba0cee350ec19400bbe33012d3aea068917ee33449892ae29c5` |
| cross_action_upgrade_to_rotate | PASS rejected on-chain | upgrade approval FAILED as rotate | `a5f47a407e952ce8695371853585942ce2ea7a064634080f075042e9c747c6bb` |
| cross_action_rotate_to_upgrade | PASS rejected on-chain | rotate approval FAILED as upgrade | `6952e82a522951ff71fa7a0093253315cdf984de804974c1c22539d522a14e36` |
| wasm_hash_swap | PASS rejected on-chain | v2 approval cannot install v1 | `63d7d7adf98aa5af2ea832b20213ea470dd1284e102f655c1fc2f4c53d54d5ba` |
| duplicate_tag | PASS rejected in simulation | HostError: Error(Contract, #2) | — (simulation) |
| unknown_tag_upgrade | PASS rejected in simulation | HostError: Error(Contract, #3) | — (simulation) |
| invalid_tag_empty | PASS rejected in simulation | HostError: Error(Contract, #4) | — (simulation) |
| invalid_tag_colon | PASS rejected in simulation | HostError: Error(Contract, #4) | — (simulation) |
| nonexistent_wasm_upgrade_valid_sig | PASS rejected in simulation | HostError: Error(Storage, MissingValue) | — (simulation) |
| nonexistent_wasm_create_valid_sig | PASS rejected in simulation | HostError: Error(Storage, MissingValue) | — (simulation) |
| truncated_signature_100B | PASS rejected in simulation | HostError: Error(WasmVm, InvalidAction) | — (simulation) |
| oversized_signature_4000B | PASS rejected in simulation | HostError: Error(WasmVm, InvalidAction) | — (simulation) |
| extend_ttl_unknown_tag | PASS rejected in simulation | HostError: Error(Contract, #3) | — (simulation) |
| deploy_fleet_non_admin | PASS rejected on submission | attacker-sourced deploy_fleet, admin auth unsigned -> FAILED | `73f97e9368e30e6eec5af32c96accec3dbdad1d7926f6374b22f3ab49a729286` |
| nonce_griefing | PASS | 18 failed attacks above, nonce still 2; valid approval next must land | — (simulation) |
| fleet_isolation | PASS live | vaults v2, payments v1 after flip | `e6d966952f088d777780b433ac3e362f640af6dd8b4a61aa28a133d26e9d1622` |
| replay_spent_approval | PASS rejected on-chain | replayed nonce FAILED | `0af6e0deb39e837f7f96d4cc763ec324a83d196f44c53679d57293134df7dd5c` |
| attacker_rotation | PASS rejected on-chain | attacker-signed rotation FAILED | `d7bdf5a659808bdd2a6cc25d0ffa547770d194ee407dca6433bcd7d461c1f0d4` |
| garbage_key_rotation_no_possession | PASS rejected on-chain | dual-sig fix: garbage key cannot countersign | `8e7e34cc32c1b977dc35f1995495711770c08b1f1352fdfb37f46ba5c7bc9c94` |
| old_key_after_rotation | PASS rejected on-chain | old key A FAILED post-rotation | `154ce095b1707f7c2ff30aa5c9462b3bbb17770dd9ecec8f6764ba973a03d7c9` |
| new_key_works | PASS live | key B flipped payments to v2 | `b4591a30ce973e4f8c1c611540c7388ba9d2751592ff7e7bd4514eae7d8a74a5` |
| ttl_extension_permissionless | PASS live | extend_ttl succeeded; expiry itself not waited out (untested live) | `f993933ddfdc0697e14f02a60e7555ea905afccde146e5a1f9bf467d95e9cc5c` |

Setup/valid txs: deploy governor `b22e45d96e9d4756092efa61e64701b680cb2b72ddea1c1c614ebc5e3a5f5721`,
create vaults `a7ce5f666f32fc2f38e8fa04c8671d8bc16c73460c7841926a4f66d53782bc6e`, create payments
`4ab22e19b3a64d12091ffd67fb38ebde5292be8cda1edf7bb444dd9c3662797b`, valid vaults flip
`e6d966952f088d777780b433ac3e362f640af6dd8b4a61aa28a133d26e9d1622`, rotation A->B
`82d43bfee4f0a17059b782c1121e2d09d7d51f3a88c6a9dbd63a1c7264df089d`, valid payments flip (key B)
`b4591a30ce973e4f8c1c611540c7388ba9d2751592ff7e7bd4514eae7d8a74a5`, extend_ttl
`f993933ddfdc0697e14f02a60e7555ea905afccde146e5a1f9bf467d95e9cc5c`.

## Coverage notes (honest labels)

- **Live-proven (FAILED tx):** wrong key, garbage sig, bit-flipped sig,
  cross-tag reuse, cross-action reuse (create->upgrade,
  upgrade->rotate, rotate->upgrade), Wasm-hash swap, replay,
  attacker rotation, garbage-key rotation, old key after rotation,
  non-admin deploy_fleet.
- **Live simulation-rejected:** duplicate tag (#2), unknown tag (#3),
  invalid tag (#4), nonexistent Wasm on upgrade AND create even with a
  valid signature (`Error(Storage, MissingValue)` — host refuses to
  point a reference at unuploaded Wasm, so a signer cannot brick a
  fleet that way), truncated (100B) and oversized (4000B) signatures
  (`Error(WasmVm, InvalidAction)` — BytesN<3309> length enforced by
  host), extend_ttl unknown tag.
- **Nonce griefing: PASS live + unit.** 18 failed attacks at nonce 2
  left nonce at 2; the legitimate approval then landed at that nonce.
  Unit test also loops 5x wrong-key/garbage/duplicate/unknown with
  nonce pinned. Failed txs roll back; nonce only bumps after verify.
- **Domain separation:** distinct contexts + payload prefixes per
  action, payload binds governor address + tag + Wasm hash + nonce;
  all cross-action/cross-tag/hash-swap reuses rejected live (above).
- **Fleet isolation: PASS live** (vaults v2 / payments v1, then
  payments flipped separately by key B).
- **create_fleet without PQ gate:** no such path exists; wrong-key
  create unit-proven rejected, cross-action create reuses live-rejected.
- **Malicious Wasm:** an attacker cannot install any Wasm without a
  valid approval naming its exact hash (hash-swap live-rejected); a
  valid signer approving hostile-but-uploaded Wasm is signer intent,
  out of scope. Nonexistent Wasm cannot be installed even by signer.
- **TTL expiry behavior: UNTESTED live** (cannot wait out ~600k
  ledgers). Permissionless extend_ttl live-proven; unknown-tag
  extend rejected. What happens to `has()`/upgrade after a reference
  entry actually expires/archives was not exercised — residual risk
  note: keep TTL extended; expiry behavior is host-defined.
- **Constructor garbage pubkey** (deploy-time self-brick) not fixed:
  deployer chooses initial key; verify `pq_pubkey_sha256` read-back
  after deploy (full-story driver already asserts this).
- Front-running a valid approval: anyone may submit a validly signed
  approval; payload binding means they can only execute exactly what
  was signed. By design, not tested as an attack.

## Reproduce

```bash
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
cd ~/workspace/testudo
cargo test -p testudo-governor          # 21/21
stellar contract build
cargo build --release -p pq-signer
NODE_USE_ENV_PROXY=1 node scripts/stress.mjs   # fresh testnet deploy + attacks
```

Secrets stay in `.local/` (gitignored, 0600), never printed/committed.
