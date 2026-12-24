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

## TTL expiry lane — 2026-12-24

Unit (separate module `contracts/governor/src/ttl_test.rs`, run in an
isolated copy against the M-of-N governor code to avoid clobbering the
parallel build; wire with one `mod ttl_test;` line next to `mod test;`):
**3/3 new tests pass** (plus existing `extend_ttl_and_deploy_auth`).

- `ttl_extend_increases_live_until`: instance TTL 4095 -> 600000 after
  permissionless `extend_ttl("vaults", 600000, 600000)`.
- `ttl_extend_before_expiry_survives_original_deadline`: extend, advance
  sequence past the original live_until, `nonce()`/`current_wasm()`
  still answer correctly.
- `ttl_expiry_archival_not_simulated_by_test_host`: **honest limit** —
  advancing sequence past live_until does NOT archive entries in the
  Soroban test host (calls still succeed; host auto-extends on access,
  TTL read back as 4095 at seq 4096). Archival is a network
  ledger-state process and restore is a `RestoreFootprint` operation;
  neither is performed by the unit env, so expiry/archival/restore
  cannot be unit-proven. On-chain consequence if TTL lapses: entries
  archive, fleet is frozen (state not lost) until anyone pays
  RestoreFootprint + extend. Mitigation is operational: keep TTL
  extended (permissionless, anyone may pay).

Live testnet (`scripts/ttl-check.mjs`, demo governor
`CCYTB3YFMGND2R7G27PS34RXPCQVDOQ4FYGAT4W3OTWRFGUII73NYWF7` + 5 fleet
instances, latest ledger 6410862): instance entries had only
~111,800 ledgers remaining (liveUntil ~6522661-6522672, ~6 days —
uncomfortably close to the Dec 29 deadline), fleet v1 Wasm code
109,176. Permissionless extension run 2026-12-24 (7 txs, ledgers
6410864-6410870): governor per-tag `4efb74d5...`/`6ebdc22d...`,
vaults instances `4ccff031...`/`c1541d55...`/`f4ee2af6...`, payments
`92a6ff22...`/`679f2aae...`. After: all instance + governor/v1 code
entries liveUntil ~7010865-7010870 (**~600,000 ledgers remaining**),
v2 code 588,235. Full hashes in `.local/ttl-proof.json`.

Still untestable live: actual archival + RestoreFootprint recovery
(cannot wait out ~600k ledgers; no short-TTL entry available to
sacrifice). Labelled untested, not claimed.


## M-of-N quorum + templates (2026-12-24, testnet)

Governor `CDZA4NUK6TQUKAZ76ZMI74WIEJ5GTE5LKFLX6M72OPGEEBFMKREZ5ULU` 2-of-3 ML-DSA-65, Wasm `084a132b751947d94f3ddb177b1372079748ec35fa3b8cdd87546c168ba3fb25`,
templates ['vaults-v1', 'payments-v1', 'game-v1'], final nonce 8. Driver `scripts/quorum.mjs`.
Breaking ABI: constructor (admin, signers, threshold), gated calls take
Vec<Approval>; old governors unaffected. Unit tests 12/12 (quorum-focused,
superseding single-key suite). Fresh console demo fleet below.

| check | verdict | evidence | tx |
|---|---|---|---|
| single_signer_insufficient | PASS rejected on-chain | 1 of 2 required FAILED | 486100b3b5c662ac1dc123df3ab8d4ade4e2a96b7d1fb9fe3000f75640f05cf2 |
| duplicate_signer | PASS rejected on-chain | same index twice FAILED | f573c13ef15f40f66970c80b777191356f3bed1be1d39ff1cc67b77f8087da6b |
| non_member_signer | PASS rejected on-chain | attacker claiming index0 FAILED | 104fbe3329aed9594b6f548ef37f8fada05a04378898189f34c4c13f6e65b2f6 |
| cross_tag_reuse | PASS rejected on-chain | vaults quorum vs payments FAILED | 64283762f2214fdb2e9bb30dcfa31ae91f89214d05381dbd590743d19a4b1a1b |
| cross_action_create_to_upgrade | PASS rejected on-chain | create quorum FAILED as upgrade | 0eb9b4aef900e57aff1c8b471a027ae7cfa372ad5889a788c003a12e4406d2d5 |
| nonce_griefing | PASS | failed quorum attacks left nonce 5 | - |
| quorum_flip_isolation | PASS live | vaults x3 v2, payments x2 v1, counters intact | d4c683e92068cb4257fadb9c515204649c270d7136da3f428794a90fcc0dfcdb |
| quorum_replay | PASS rejected on-chain | spent nonce quorum FAILED | aac3b23c316d5770e4510b52df19be61ffd166371c3d6bb476abc4e2cbaf75ab |
| rotation_single_signer | PASS rejected on-chain | 1 approval cannot rotate set | f2c2409cdb0d49c4d06e0b0546a26c097bb3528a384d23727ac8655eec263734 |
| rotation_missing_countersignature | PASS rejected on-chain | new signer f did not countersign | 3715c7c4a60e906fcdb0531f358e3ede66d007195913beec3464b53b75072719 |
| rotation_under_quorum | PASS live | 2-of-3 old quorum + all new countersignatures | 3fdad4ccd5372ea0b92093b4b224e4c3d4e59c8e69085d3700da5d71dabd02f8 |
| old_signers_after_rotation | PASS rejected on-chain | a+b quorum FAILED post-rotation | 2a6690dccb98ccf27d90d80b7135f406edad87df7a9f527c82082ee12e4fd352 |
| new_quorum_works | PASS live | d+f flipped payments v2 quantum-governed | c02f21832bbd05049d96ebfd17a93e1ccb7f1e5300502e1a1f11b81d93b07cc4 |

Key txs: deploy `0ca8f06e3e86f45a7477804f98bbc555723332b1d486f31a1ec97fe4b54cd51e`, vaults quorum flip
`d4c683e92068cb4257fadb9c515204649c270d7136da3f428794a90fcc0dfcdb`, rotate signers `3fdad4ccd5372ea0b92093b4b224e4c3d4e59c8e69085d3700da5d71dabd02f8`,
payments new-quorum flip `c02f21832bbd05049d96ebfd17a93e1ccb7f1e5300502e1a1f11b81d93b07cc4`.

Fresh demo fleet (all v1, live-flip ready): governor `CA4MUQMWZE3VUR7ZEY5GN5UU4SIT7L6A7K3QFDIE7G4TTK3MUFX3PFAF`,
nonce 4, 2-of-3, signer-set sha256 `51c1bdfa89210ffdb1822fd836991ab0648db046535a865a90160184a83b2c74`,
vaults x3 + payments x2 via templates. Flip vaults at nonce 4, payments at 5.
