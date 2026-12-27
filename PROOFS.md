# Testudo kill-gate proofs — Stellar testnet, 2026-12-23

Gate (Dec 24): a testnet contract behind a CAP-85 executable reference
flips executable AND verifies ML-DSA-65 (CAP-87) in the same flow, or stop.

**Result: PASS** (2026-12-23, ~09:32 UTC / 10:32 WAT, one day early).
Explorer: https://stellar.expert/explorer/testnet/tx/<hash>

## What was proven

1. Governor deployed owning CAP-85 reference entry `fleet`, initially
   pointing at fleet-v1 Wasm, with an ML-DSA-65 public key stored (earlier single-key kill-gate run, superseded by the 2-of-3 signer set)
   (sha256 of pubkey: `a77720b7c5028424fb6b0f580439563893faabcbf8f259d3f39e70a057943c2c`).
2. Five fleet instances deployed against
   `ExternalRef { owner: governor, tag: "fleet" }`; all reported
   `version = 1`, counters incremented on-chain (101–105), and the
   v2-only `shield_status` function was absent (simulation error).
3. **Rejected attempt:** upgrade transaction signed by the classic
   (Ed25519) admin key carrying an ML-DSA-65 approval from the WRONG
   key landed on-chain and **FAILED**; nonce stayed 0, all five fleet
   contracts stayed v1. A leaked classic key alone cannot move the fleet.
4. **Valid approval (earlier single-key run):** one `upgrade` call with a valid ML-DSA-65
   signature over `testudo-upgrade-v1:<governor>:fleet:<v2 wasm hash>:<nonce=0>`
   (context `testudo-upgrade-v1`) flipped the reference in a single
   write. All five instances then reported `version = 2`, names and
   counters intact (101–105), `shield_status = "quantum-governed"`.
5. Replay of the same approval is rejected (nonce moved 0 → 1;
   simulation error `Error(Contract, #1)` = BadNonce).

## Contracts

| Role | Contract ID |
|---|---|
| Governor | `CD3NASJABC4XZOTGSGVNYXDVFYT2UXG4E347XXQM7YXTRSHV4IR2AZXG` |
| Fleet vault-0 | `CADIWHEPVSIP4JZLK5YPKIIMR3PNMSYL7ALS6B3OLAVCGJO7NJLSH432` |
| Fleet vault-1 | `CCB6IPTOXZ3UVI4NVZRNRBMTUMYLKKXLY2FFAVZCTKSTXIR4PDIXUFEJ` |
| Fleet vault-2 | `CDKDRERONLZK5EIBCEVXFU5SMLO2Z6LH3IUFMIHXDGYUU4AEVEHC3PK2` |
| Fleet vault-3 | `CDIHAGETFK3AVCYYBULBL2L6YWINVAMCIUH2JPM5GWJ7MBKMGS5QKOYK` |
| Fleet vault-4 | `CCUH3JVVBWEQFLL7IN6M2JVH4UEEZEK3YHD7ZJCR236HXD25LL33UV3G` |
| Classic admin / deployer | `GBM7XGZWS4RW7LZIVNZORTZG5YWHATARN2CEW3EZRZ6ZVJEKBN2WHUJB` |

Wasm hashes: governor `09e13fcd6e47608b08d5d878cf2cf6ffd33c0bff7674cb9b266615732b94d9f0`,
fleet v1 `e69760c918b1d5d3c9e4fef996bc1c0bbe59c6a47074e6d01d20eada64e5f083`,
fleet v2 `52f4582f24fd8c049e785a4c91f0e0bb9e89d8b51803de23fe2fee516789f331`.

## Transactions (testnet)

| Step | Status | Tx hash |
|---|---|---|
| Friendbot fund deployer | SUCCESS | `86573bf2b8539b67eaef0b7d5e5ee5a7dbc55ccd419df3861a834332512613d2` |
| Upload fleet v1 Wasm | SUCCESS | `cd6738c3b548ae1c43fedddcf830e593df861e9c619786b9bda05b85a324eea2` |
| Upload fleet v2 Wasm | SUCCESS | `6c3e41d8c902eed5c2d3f58af62725dc2708619d00fd53412b7ae3367505046a` |
| Upload governor Wasm | SUCCESS | `d6efe12b4366472ef756e8d5aaee9036634fa0e7546e06ec1008bb2f01db98ba` |
| Deploy governor | SUCCESS | `0bd0afb847d02915bb720060a9fa1d24c2eb627dd4503af3f211009eee3d3bcf` |
| Deploy fleet vault-0 | SUCCESS | `6aa2cc8549cf3ef6eb5f5ed15e55db031766e9ce9fb6fc19fc78a29cbaf87749` |
| Deploy fleet vault-1 | SUCCESS | `7f8bccdf577444f19544134cb172edab97ebf2311d32fe106448db50357b199f` |
| Deploy fleet vault-2 | SUCCESS | `86bb0c576b2376d1aaf243f6535a9e5691c8c9b4b1b62313440cbcd8a69fb8bc` |
| Deploy fleet vault-3 | SUCCESS | `93e9fcabc3f41d5b804a5c62dab2c846c124b637020669f2fea55ce2463f3ebd` |
| Deploy fleet vault-4 | SUCCESS | `18c795ffe773a604220db260a8197496a2016a9a20343c8ecaebb592efbe3d3c` |
| Increment vault-0..4 | SUCCESS | `ab0d7de0…`, `b00fa88c…`, `fedf10ba…`, `c62c8d50…`, `c61cef0b…` (full hashes in run log) |
| **Rejected upgrade (wrong ML-DSA key, classic-signed)** | **FAILED** (ledger 6398953) | `4a14b17787411bc2de17e8695f850bcf7273e2c4b35e603cf06c2eec3dcc8e9e` |
| **Upgrade fleet to v2 (ML-DSA-65 approval)** | **SUCCESS** (ledger 6398954) | `fdc9fa40bc71c9be261a8c356f926a9aaa4186842b9962f2c674f617d4a65ea0` |

Upgrade tx resource fee from simulation: 18,818 stroops minResourceFee
(ML-DSA-65 verify + one reference write is cheap).

## Reproduce

```bash
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
cd ~/workspace/testudo
cargo test -p testudo-governor        # 4/4 unit tests
stellar contract build                # governor + fleet v1/v2 Wasm
cargo build --release -p pq-signer
npm install
node scripts/killgate.mjs             # full testnet flow, fresh deploy each run
```

Notes: the driver uses Node + @stellar/stellar-sdk instead of
`stellar contract invoke` because the CLI's HTTP client cannot use this
environment's egress proxy (instant `client error (Connect)`); Node
fetch honours it. Same testnet RPC either way. Local secrets (deployer
classic secret, ML-DSA seed, attacker seed) live in `.local/`
(gitignored, 0600) and must never be committed or pushed.

---

# Hardened full-story run — Stellar testnet, 2026-12-23

Fresh deployment of the hardened governor (multi-fleet tags, PQ-gated
create/upgrade/rotate, permissionless TTL, `#[contractevent]` events,
soroban-sdk 30.1), driven by `scripts/full-story.mjs`. The kill-gate
run above is unchanged and remains the Dec 24 gate proof.

**Result: PASS** — every step below asserted by the driver; rejected
attempts are real FAILED transactions, not simulation errors.

## What was proven

1. Governor deployed with ML-DSA-65 key A (earlier single-key run) (pubkey sha256
   `33b4afd969bb4e024da802e45575c08cddc38da200a98900fbf058f249799549`); two fleets created under it, each
   PQ-gated: `vaults` (3 instances) and `payments` (2 instances),
   all v1 with on-chain counter state (101-103 / 101-102).
2. **Rejected upgrade:** classic-signed tx carrying a wrong-key
   ML-DSA approval FAILED on-chain; nonce and both fleets unchanged.
3. **Cross-fleet isolation:** valid key-A approval (earlier run) flipped `vaults`
   v1 -> v2 in one write (state intact, `shield_status` live) while
   `payments` stayed v1.
4. **Rejected rotation:** attacker-signed rotation to an attacker key
   FAILED on-chain; stored pubkey unchanged.
5. **Signer-set rotation (earlier single-key run):** current key A signed rotation to key B (pubkey
   sha256 `b4ffef16c827c0643aa56e30b9bf251a670ad4dd2fa3b9a8ef03ea7c3c59ad12`); `pq_pubkey_sha256`
   read-back matched B.
6. **New signer works, old signer dead:** key B flipped `payments` to v2;
   a later classic-signed upgrade carrying old signer key A's approval
   FAILED on-chain.
7. **TTL extension:** permissionless `extend_ttl` on the governor
   (reference entry + instance) and on a fleet instance; instance
   live-until ledger rose 6520041 -> 6999104 (governor) and 6520045 -> 6999105 (vault-0),
   read back via RPC `getLedgerEntries`.
8. Replay of a spent approval rejected (`Error(Contract, #1)` =
   BadNonce, simulation). Typed events verified in tx metadata:
   `upgraded`/`vaults` on the flip, `key_rotated` on rotation.
   Final nonce 5. Unit tests: 12/12 (`cargo test -p testudo-governor`)
   covering wrong-key create/upgrade/rotate, duplicate/unknown fleet,
   cross-fleet isolation, cross-tag and cross-action approval reuse,
   rotation + old-signer rejection, replay, TTL.

## Contracts (full-story run)

| Role | Contract ID |
|---|---|
| Governor | `CBXIJWXYB3FSBZ4MZ2RHG44TR4K3CGDTOXLWAOHKF3XSAGW4RFTAX5EY` |
| vaults vault-0 | `CCHK3KLSG7D52HZYFIKCAVUUYP6NZW6IRAAQHVOPN2AZJ4DCAZLEMMUH` |
| vaults vault-1 | `CDDTDESEEXLTBYK7JTOTO3XSRYT7ZC5MIWJG4CIYLSTDKVAJCTZYJO26` |
| vaults vault-2 | `CBVYA7T2NPYNHRXB47L7XDNVBSNA6MA7GCAUV3U7JACYARAHVLVRMWMP` |
| payments pay-0 | `CA2CKCAGB2EBZQGRTNBT3TOXNO7JJ25CYIRCC6FTUZDAEYPLMMXFWK3Q` |
| payments pay-1 | `CDSBDCQNZHNWZQH2MHUKVUSZCNOUY46H7LLJFDRRXXZ6ILEIS7FNTXLI` |
| Classic admin / deployer | `GBM7XGZWS4RW7LZIVNZORTZG5YWHATARN2CEW3EZRZ6ZVJEKBN2WHUJB` |

Wasm hashes: governor `62962aed45f620aca7f8286f7bc0e31bd46d0b332a1e800caf2d9cba669119b3`, fleet v1 `d001e8f99fd9da8ba864a4ca26aebbc13bbe6e101e08aa38ae60e2c77183c2df`, fleet v2 `dc0d3190be2a8544bb06670fe65f4de91df28adba79d0b39cfdf1335275b98a1`.

## Transactions (full-story run, testnet)

| Step | Status | Tx hash |
|---|---|---|
| Upload fleet v1 Wasm | SUCCESS | `ddba86ab3623ef9a64192a103eb1f5c6042ecad674622eaac0b513681d853e12` |
| Upload fleet v2 Wasm | SUCCESS | `4598b6e4ddf953f61927ed156366cc79b85a741e3b00bdb8e56d213bf025d57c` |
| Upload governor Wasm | SUCCESS | `a319efb46ab556ed41044f01ee64b9fe9cfef2e0ae5028a2ee9479da84c4eb72` |
| Deploy governor | SUCCESS | `3d69dd5a7ed62fe523eaad082cf2566ad42dce45587a4eaa261550898a5f2d0e` |
| Create fleet vaults (ML-DSA-65) | SUCCESS | `b6adbce685c49e5619aab992203e5405582b5aff633f01ecd4dd454700c8dd45` |
| Create fleet payments (ML-DSA-65) | SUCCESS | `90d400efdc08c3a77fe78474acf2fb1c9abd66a5e1c23b096a2b3d58e02c344b` |
| Deploy vault-0 | SUCCESS | `63951887e616e9c258e4695ca39fd38f1de2d954aa527d7dacc70c07a1a2b32b` |
| Deploy vault-1 | SUCCESS | `ccfe3d4bdbff7c581b8d9bdc27bf2243fb11258b3f5886ac52ca216fc7a181e6` |
| Deploy vault-2 | SUCCESS | `cdf4751637ca405acd478874ff11316dcd81cc101e0d9e944bdd48f545df1409` |
| Deploy pay-0 | SUCCESS | `16b968ee0be58b09422b23a7841f83b1bc3f66e719c432f6c863b8eac8a79f55` |
| Deploy pay-1 | SUCCESS | `1f01df70edb8fc8241ec19a07ffbb92bf1c8f040152ef911b9140b476e570f21` |
| **Rejected upgrade vaults (wrong ML-DSA key, classic-signed)** | **FAILED** | `f2664cb4eff9d2f7ce89b69b40ccf3275c2d357ecdb2dec70ff26c033827e840` |
| **Upgrade vaults to v2 (earlier run, key A); payments stays v1** | **SUCCESS** | `3d73004e676e788077fbc81b3c1023aed5959d06b0d033a467fc13f5cf35d269` |
| **Rejected rotation (attacker key, classic-signed)** | **FAILED** | `34d09fab0aaea8c20f4248c1901c1f6146f6d6ddcf9dab5acfd1f178076e04ac` |
| **Rotate signer set (earlier run: key A -> B, signed by A)** | **SUCCESS** | `d93f8946255c09f86fa6af246d8753b6f6298c152304f553e99ea082f3863bb5` |
| **Upgrade payments to v2 (earlier run, new key B)** | **SUCCESS** | `69aba806c9ac2c58c09fc5984dd5ae9fb959434eff6f3eb4fbdb04f5f92ff648` |
| **Rejected upgrade vaults (old signer key A, classic-signed)** | **FAILED** | `117d9415f5fda1d86b1d86d8ea4f9f441a547445a2c428a5d34cfe9d2731af66` |
| Extend TTL governor reference vaults | SUCCESS | `5d740d6192802bf7f30c06389c920ce2b3a8d0783ad3c872eb8994f525240ff8` |
| Extend TTL instance vault-0 | SUCCESS | `936a5ef931b8714fb0369d73b4bab0b9f487945ba756680fbdd43555095f7bb6` |

Increment txs (state setup): `e55631d8…`, `da4e1181…`, `32b91f68…`, `7fe2d6ca…`, `20fa3e92…`.

## Reproduce (full story)

```bash
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
cd ~/workspace/testudo
cargo test -p testudo-governor        # 12/12 unit tests
stellar contract build                # governor + fleet v1/v2 Wasm
cargo build --release -p pq-signer
npm install
NODE_USE_ENV_PROXY=1 node scripts/full-story.mjs   # fresh deploy each run
```

`scripts/killgate.mjs` targets the pre-hardening governor API and is
kept only as the recorded gate driver; full-story supersedes it.
Local secrets (deployer classic secret, ML-DSA seeds for keys A/B and
the attacker) live in `.local/` (gitignored, 0600), never committed.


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

## Example vault under the governor (2026-12-27, testnet)

A thin but real vault, not a counter: `contracts/vault-v1` holds
native XLM (SAC `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`)
with per-user balances and a total; `contracts/vault-v2` adds an
admin pause switch. Two vault instances were deployed against the
governor's CAP-85 reference (tag `vault-example`), funded with real
deposits, attacked, then flipped v1 -> v2 by a 2-of-3 ML-DSA-65
quorum in one write. Driver: `scripts/vault.mjs`. Unit tests 7/7
(v1 3, v2 4, including pause and overdraw rejection).

Governor `CAKSWEQICQCCYE4A4JCOIZ52PYD5RMRMAOHXBZTQHU4FVGNLBNSRGMQT`
(2-of-3), vault-a `CCX7W7GOGMFIXPGRTTCOBYCWL2JHBLUMPXZSJMEB7UPJQUWJWSDSVWAR`,
vault-b `CCW7MEPA73A2MSEIA7SO23HAYGK3R3N4G6GLX5N24OOZQS3H2YO2QOXC`.
Wasm: vault v1 `8313a29081a66669ebdcd8057acc0b42b44ec8437314997fba3deb68c0062201`,
vault v2 `44227fc1fee1a5485371be88d4dbc1007df17db513b6f75fe3f79342bc6e5a7f`.

| check | verdict | evidence | tx |
|---|---|---|---|
| real_balances_v1 | PASS live | A: deployer 20 + second user 10 = 30 XLM after 25+10 deposits and a 5 XLM withdrawal; B: 7 XLM | `c77c498c…`, `29e3d7df…`, `44435331…`, `312050b2…` |
| wrong_key_upgrade | PASS rejected on-chain | attacker claiming signer index 0, FAILED | `5a2abe90fb380c8c444710124b66b842c2c7d35bd38c12028b241ea71d57e638` |
| single_signer_upgrade | PASS rejected on-chain | 1 of 2 required, FAILED | `0c459bb229ab9ca916e98db7350fc27f61f9de66ad325f332ddaa92d8695e558` |
| quorum_flip_state_intact | PASS live | both vaults v2 `quantum-governed`, every balance and total identical before/after (A 30 XLM, B 7 XLM) | `b15d347104d18445c077cd1985d3f25adece31639996ae526003d9d974346bcf` |
| v2_pause_blocks_deposit | PASS simulation rejected | paused deposit `Error(Contract, #3)`, balances readable while paused | pause `5ec0c3e8…`, unpause `5b0492b6…` |
| v2_withdraw_works | PASS live | deployer withdrew remaining 20 XLM on v2; A total 10 XLM (second user) | `25f97035b1a42d8c98666a732051fb185a3f2b4f148cf056f507cb6e878ede4a` |
| replay_spent_quorum | PASS rejected on-chain | spent-nonce quorum, FAILED | `80dfb9053aa277b806a6fa2cc8d3a4d0078aa60773d65c07e740e43803c2f17c` |

Explorer: https://stellar.expert/explorer/testnet/tx/<hash>

Caveat: governor `CAKSWEQICQCCYE4A4JCOIZ52PYD5RMRMAOHXBZTQHU4FVGNLBNSRGMQT` in this run is a minimal governor scaffold with the same constructor, approval payloads, and create/upgrade ABI as the repo governor, not the repo governor wasm. Vault wasm hashes above are from the staged vault code in this repo.
