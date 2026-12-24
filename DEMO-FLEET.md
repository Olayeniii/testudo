# Testudo demo fleet — fresh, live-flip ready (2026-12-23)

Deployed by `scripts/demo-fleet.mjs` on Stellar **testnet** with the
post-stress fixed governor code. All fleets on v1; no flip performed
yet — the console demo flips live. Interface: `CONSOLE-SPEC.md`.
Secrets (admin classic secret, demo ML-DSA seed
`.local/demo-a-seed.hex`) stay in `.local/` only — never commit,
push, or paste them anywhere. A signature produced from the seed is
safe to paste into the console (single-use, bound to
governor+tag+wasm+nonce).

- **Governor:** `CCYTB3YFMGND2R7G27PS34RXPCQVDOQ4FYGAT4W3OTWRFGUII73NYWF7`
- **Admin (classic, deploy_fleet only):** `GBM7XGZWS4RW7LZIVNZORTZG5YWHATARN2CEW3EZRZ6ZVJEKBN2WHUJB`
- **Nonce:** `2` (create vaults = 0, create payments = 1; next approval uses 2)
- **ML-DSA-65 approval pubkey SHA-256:** `96fe738357c6b003b3a22264f1105e043692c6ae85cd0b6f8be30b13bbf9608a` (verified against `pq_pubkey_sha256()` on-chain)
- Governor Wasm: `8df8a9814cba1727efb6fc218244ce455714997c185fc7f9cde12bc9a7b26855` (fixed code, same as stress run)
- Fleet v1 Wasm (current for both fleets): `d001e8f99fd9da8ba864a4ca26aebbc13bbe6e101e08aa38ae60e2c77183c2df`
- Fleet v2 Wasm (flip target, already uploaded): `dc0d3190be2a8544bb06670fe65f4de91df28adba79d0b39cfdf1335275b98a1`

## Fleets (asserted at deploy: version 1, counters as shown)

`vaults` — current_wasm = v1
- vault-0 `CBUKWKNBAUS52FRUYBWCRIRSO56AZ5SIT5DPQOQNXLQPH7QSUHKPPAAK` counter 101
- vault-1 `CBGLTOE2H76TLJGU4DP2RZCCMLMGB4ALCTHPQ6W7TTY2Z6TG34DUOOGR` counter 102
- vault-2 `CA6JHL22RJB7FEKV3ML35AEEMSMKTO3PFILKREREMDL2EUK4IIO2F2WM` counter 103

`payments` — current_wasm = v1
- pay-0 `CBIQAOHZPE2KSVWXYVLEYIE3IEA3WYAJ4PFVLGX6RDCGQVKNFOCY4FSZ` counter 101
- pay-1 `CA3FXLMCLW4AHXEBVD5UNVSTSHIEN3SJDNOW7YWCROXAOED5TTJIH46T` counter 102

## Deployment txs (testnet, all SUCCESS, ledgers 6401699–6401714)

- upload fleet v1 `613e601c964bf675f82b6275d1bb147e612d48ed6f3070ca5028957bf054114a`
- upload fleet v2 `829796410f3de6d1dfa775286b62ee91446331a97bc1520961df5db7a9e2f12a`
- upload governor `0b7c0027e2cf4600c4443f53c692bf35617ea560e43d24eb1e6f202bd2c8a572`
- deploy governor `34a1b340ae73545636ac13053163dd9975ecce4e0bddf1019ac589ad98abdf17`
- create_fleet vaults (nonce 0) `4cfbf3e627ad0b8be62605d736e337171e9ff1b40bac6d76560b9efdfe87e84c`
- create_fleet payments (nonce 1) `fa9e81cb9e3522d9152d42924ae9a65a79475085456a7709847dbcebf5df5796`
- deploy vault-0/1/2 `a2dd50c2…f13c6` / `b587c289…c0` / `12987e88…265e8` (full hashes in `.local/demo-proof.json`)
- deploy pay-0/1 `a8253ce9…3918` / `6d115109…1566`
- increment ×5: counters 100+i → 101+i (hashes in `.local/demo-proof.json`)

Explorer: `https://stellar.expert/explorer/testnet/tx/<hash>`

## Live flip from here

Sign locally (seed never leaves the operator machine), paste the
6618-char signature hex into the console, wallet-sign with any
funded testnet account, submit:

```bash
./target/release/pq-signer sign .local/demo-a-seed.hex \
  CCYTB3YFMGND2R7G27PS34RXPCQVDOQ4FYGAT4W3OTWRFGUII73NYWF7 \
  vaults dc0d3190be2a8544bb06670fe65f4de91df28adba79d0b39cfdf1335275b98a1 2
```

Then payments at nonce 3 (same command, tag `payments`, nonce `3`).
Read `nonce()` before signing if unsure — failed attempts don't
consume it. Flip back to v1 by signing the v1 hash at the then-current
nonce, or redeploy fresh with `node scripts/demo-fleet.mjs` (new
governor + seed; update this file).


## Fresh quorum demo fleet (2026-12-24) — supersedes above for console
Governor `CA4MUQMWZE3VUR7ZEY5GN5UU4SIT7L6A7K3QFDIE7G4TTK3MUFX3PFAF` nonce 4 2-of-3 signer-set sha256 `51c1bdfa89210ffdb1822fd836991ab0648db046535a865a90160184a83b2c74`
Templates vaults-v1/payments-v1; vaults: CDVJ4CNTDYJDSBQQDYPRRRG3L6A2LQBC4NKOPKN5F6JTQUYQE3T2K4NE, CCGEBY6IMWWYOU5UTROOCJO3E74PD4LHGSGCIV3ZNAZVB3E4ZMRFNSQG, CD7DWUNDADZAVR2Q7SMACJRI3ZVVPMOKTMG6JK3MO7IUCN3VTHKOWAHI
payments: CATWKXHYMVGW7TKIWI3SLOOUT3RHGKVVJSZIBMIQD6FY2HJT6PS2FMKC, CCPE7LEBFDCSX7KWRSMIU6KDFVSGUSVD3GFQI3WC6FISCBOD3OWFKHXM
All v1 counters 101-103/101-102. Flip needs 2 approvals (demo-a/b/c seeds in .local):
`pq-signer sign .local/demo-a-seed.hex CA4MUQMWZE3VUR7ZEY5GN5UU4SIT7L6A7K3QFDIE7G4TTK3MUFX3PFAF vaults dc0d3190be2a8544bb06670fe65f4de91df28adba79d0b39cfdf1335275b98a1 4` and same demo-b, indices 0,1.
Console must use Approval vec ABI (signature field before signer_index in ScMap).
