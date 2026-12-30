<div align="center">

# TESTUDO

### No admin key to steal.

**A 2-of-3 quantum-safe quorum upgrades your whole contract fleet, or nothing moves.** Testudo is an upgrade governor for teams running many Soroban contracts: every contract in a fleet points at one shared executable reference, and flipping it only happens with ML-DSA-65 quorum approvals verified on-chain — one leaked signer key is not enough.

[**Try it live →** testudo.iyforge.xyz](https://testudo.iyforge.xyz) · [Watch the demo](https://youtu.be/7iuMcEN10Zc) · [Proof transactions](#proof-not-promises) · [Architecture](#architecture) · [How to run](#how-to-run)

![Stellar Hacks Full Orbit](https://img.shields.io/badge/Stellar%20Hacks-Full%20Orbit-021129?style=flat-square) ![CAP-85](https://img.shields.io/badge/CAP--85-executable%20references-3B5BDB?style=flat-square) ![CAP-87](https://img.shields.io/badge/CAP--87-ML--DSA-5C940D?style=flat-square) ![No classic admin key](https://img.shields.io/badge/classic%20admin%20key-none%20%E2%9C%93-2F7A55?style=flat-square) ![Tests 17/17](https://img.shields.io/badge/tests-17%2F17-2F7A55?style=flat-square)

</div>

---

## Contents

- [Who carries the key today](#who-carries-the-key-today)
- [What only Testudo does](#what-only-testudo-does)
- [Try it](#try-it)
- [Proof, not promises](#proof-not-promises)
- [The demo, scene by scene](#the-demo-scene-by-scene)
- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Sponsor features, and where they live](#sponsor-features-and-where-they-live)
- [How to run](#how-to-run)
- [Repository map](#repository-map)
- [Security and trust model](#security-and-trust-model)
- [Objections, answered honestly](#objections-answered-honestly)
- [Honest limits](#honest-limits)
- [Roadmap](#roadmap)
- [For the judges](#for-the-judges)
- [License](#license)

## The console

| The story in three frames |
| :---: |
| ![A leaked key tries to upgrade the fleet. Rejected.](readme-assets/story-1-rejected.png) |
| **1. The heist fails.** A leaked key tries to upgrade the fleet. Rejected, nothing moved. |
| ![A 2-of-3 quantum-safe quorum. The fleet moves together.](readme-assets/story-2-flip.png) |
| **2. The save.** A 2-of-3 quantum-safe quorum. The fleet moves together, state preserved for compatible storage layouts. |
| ![Every attempt on record.](readme-assets/story-3-proof.png) |
| **3. The proof.** Every attempt on record, hash-linked to the explorer. |

---

## Who carries the key today

Picture the on-call admin at 2 a.m.: one classic key in a wallet extension stands between a leaked laptop and every contract the protocol runs. That is the seat Testudo empties.

- **Protocol operators** running vaults, payments, and market contracts as one fleet. An upgrade lands on all of them in a single write, so nobody wakes to half the fleet on new code.
- **Treasury desks** custodying funds behind upgradeable contracts. Authority sits with offline post-quantum signers, not a hot wallet, so a phished machine cannot move code.
- **The named key-holder** who carries upgrade risk personally today. Approvals are single-use, bound to one fleet and one target hash, and anyone can submit them, so the signers stay offline and the blame seat disappears.

Multisigs and timelocks guard a classic key; they do not remove it. Testudo takes that key out of the upgrade path entirely.

## What only Testudo does

1. **No classic key holds upgrade authority.** Not a multisig around it, not a timelock in front of it. The upgrade path does not accept classic signatures at all, so a stolen classic key cannot upgrade. ML-DSA seeds and signed approvals can still be phished; approvals now expire and can be cancelled by quorum.
2. **The fleet moves together or not at all.** One executable reference per fleet, one write upgrades every instance. No partial-fleet states, no contract left on old code.
3. **Approvals are single-use and bound.** Each ML-DSA-65 approval names the governor, the fleet tag, the target Wasm hash, and a nonce. Replay it, point it at another fleet, or swap the hash, and the chain rejects it.
4. **Failed attacks do not burn the nonce.** Per-scope nonces advance only after success, so one fleet cannot invalidate another fleet's pending approval. Fees and RPC load still cost the submitter.
5. **Rotation is guarded, not magic.** Current quorum plus every new signer countersigning, threshold at least 2 and signers above threshold. Losing too many signers is still unrecoverable; keep backups and a ceremony checklist.
6. **Fleet templates.** Quorum-gated templates (vaults, payments, game) register approved code once; new fleets are created from them under the same quorum.

Each of those is a contract code path with a transaction below, not a claim in a pitch deck.

## Scoring, point by point

| Weight | What carries it |
| :--- | :--- |
| **Working product (30)** | Live console at [testudo.iyforge.xyz](https://testudo.iyforge.xyz), live demo fleet on testnet, flip shown in the recording. Every claim below is a clickable transaction, rejections first. |
| **Innovation (25)** | CAP-85 executable references governed by CAP-87 ML-DSA verification. No classic admin key anywhere in the upgrade path, not a multisig around one. |
| **Market fit (25)** | Multi-contract teams and treasury operators who already pay for multisigs, timelocks, and ceremony to protect upgrade authority. Testudo removes the weakest link and upgrades atomically. |
| **Code quality (20)** | 17/17 tests plus the prior stress suite from a fresh clone, 18 failed attacks with nonce pinned, two self-found breaks fixed and re-attacked. |

---

## Try it

Five labelled runs appear in this README. They are separate testnet governors; do not read one run's transactions as another's.

- **Console:** https://testudo.iyforge.xyz — replays the proven full-story run, and can flip the live demo fleet with a connected testnet wallet plus pasted off-browser quorum signatures.
- **Proven full-story run:** governor [`CBXIJWXYB3FSBZ4MZ2RHG44TR4K3CGDTOXLWAOHKF3XSAGW4RFTAX5EY`](https://stellar.expert/explorer/testnet/contract/CBXIJWXYB3FSBZ4MZ2RHG44TR4K3CGDTOXLWAOHKF3XSAGW4RFTAX5EY). The run the console ledger shows.
- **Stress run:** governor [`CCHN3LX2A23USZZI7GMPUHS35B6JP4JZWQ6USOQB3IJLP4YL6ZOFROZ3`](https://stellar.expert/explorer/testnet/contract/CCHN3LX2A23USZZI7GMPUHS35B6JP4JZWQ6USOQB3IJLP4YL6ZOFROZ3). The proof table below, on the fixed code.
- **Quorum run:** governor [`CDZA4NUK6TQUKAZ76ZMI74WIEJ5GTE5LKFLX6M72OPGEEBFMKREZ5ULU`](https://stellar.expert/explorer/testnet/contract/CDZA4NUK6TQUKAZ76ZMI74WIEJ5GTE5LKFLX6M72OPGEEBFMKREZ5ULU). The 2-of-3 proof run, templates vaults/payments/game, final nonce 8.
- **Hardened v2 fleet (current):** governor [`CDLSUKSZBLPYK2WO2PIBRLJIA77RDX54VIUVQD3IVSVN5OIRYRYYWRRO`](https://stellar.expert/explorer/testnet/contract/CDLSUKSZBLPYK2WO2PIBRLJIA77RDX54VIUVQD3IVSVN5OIRYRYYWRRO). Network-bound, expiring, per-fleet-nonce approvals; epoch 1 after rotation. `vaults` rolled back to v1 by quorum (ready for the live console flip), `payments` on v2. Earlier runs below stay labelled as earlier code.

## Proof, not promises

### Stress run (governor `CCHN3LX2…OFROZ3`)

Every claim in this table is a real testnet transaction from the stress run, on the fixed code. Click through.

| What happened | Result | Transaction |
|---|---|---|
| Wrong-key ML-DSA approval submitted | Rejected on-chain, fleet stayed v1 | [tx](https://stellar.expert/explorer/testnet/tx/ae81d8125255cfe43eb0dc262e8098ffc672b8cbf5ff321f1ca26f5ffaf1bf6b) |
| Garbage (all-zero) signature | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/c72aa0d0b2765373813a3733832a9fb62231651b5c1ba60b274251cc0698196b) |
| Approval for `vaults` replayed against `payments` | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/ce781ebdfb068b7acc192ca9fbf9e96d96234dc347510781d104dd7c859892b4) |
| Spent approval replayed | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/0af6e0deb39e837f7f96d4cc763ec324a83d196f44c53679d57293134df7dd5c) |
| Attacker tries to rotate the signer set | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/d7bdf5a659808bdd2a6cc25d0ffa547770d194ee407dca6433bcd7d461c1f0d4) |
| Valid quorum approval flips `vaults` v1 → v2 | All 3 contracts moved together, state preserved for compatible storage layouts, `payments` untouched | [tx](https://stellar.expert/explorer/testnet/tx/e6d966952f088d777780b433ac3e362f640af6dd8b4a61aa28a133d26e9d1622) |
| Signer-set rotation (earlier single-key run: key A → B, dual-signed) | Succeeded; old signer dead immediately | [tx](https://stellar.expert/explorer/testnet/tx/82d43bfee4f0a17059b782c1121e2d09d7d51f3a88c6a9dbd63a1c7264df089d) |
| Old signer tries to upgrade after rotation (earlier run) | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/154ce095b1707f7c2ff30aa5c9462b3bbb17770dd9ecec8f6764ba973a03d7c9) |
| New signer flips `payments` v1 → v2 (earlier run) | Succeeded | [tx](https://stellar.expert/explorer/testnet/tx/b4591a30ce973e4f8c1c611540c7388ba9d2751592ff7e7bd4514eae7d8a74a5) |

18 failed attacks in a row did not move the approval nonce. The next legitimate quorum approval landed at the same nonce.

### Quorum run (governor `CDZA4NUK…EEBFMKREZ5ULU`)

The 2-of-3 run behind the headline claim. One signer is not enough, and neither is the same signer twice.

| What happened | Result | Transaction |
|---|---|---|
| Single signer tries to upgrade | Rejected on-chain, 1 of 2 required | [tx](https://stellar.expert/explorer/testnet/tx/486100b3b5c662ac1dc123df3ab8d4ade4e2a96b7d1fb9fe3000f75640f05cf2) |
| Same signer counted twice | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/f573c13ef15f40f66970c80b777191356f3bed1be1d39ff1cc67b77f8087da6b) |
| Non-member claiming a signer slot | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/104fbe3329aed9594b6f548ef37f8fada05a04378898189f34c4c13f6e65b2f6) |
| Quorum approval for `vaults` reused on `payments` | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/64283762f2214fdb2e9bb30dcfa31ae91f89214d05381dbd590743d19a4b1a1b) |
| Valid 2-of-3 quorum flips `vaults` v1 → v2 | All 3 moved together, `payments` untouched | [tx](https://stellar.expert/explorer/testnet/tx/d4c683e92068cb4257fadb9c515204649c270d7136da3f428794a90fcc0dfcdb) |
| Spent quorum approval replayed | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/aac3b23c316d5770e4510b52df19be61ffd166371c3d6bb476abc4e2cbaf75ab) |
| Signer rotation under quorum + all new countersignatures | Succeeded; old signers dead immediately | [tx](https://stellar.expert/explorer/testnet/tx/3fdad4ccd5372ea0b92093b4b224e4c3d4e59c8e69085d3700da5d71dabd02f8) |

Full table, including cross-action reuse and rotation attacks, in `PROOFS.md`.

### Proven full-story run (governor `CBXIJWXY…AX5EY`)

The console ledger replays this earlier run from its starting point (vaults v2, payments proposal open on v1): wrong-key, attacker-rotation, and old-signer rejections, signer-set rotation (earlier single-key run, key A to B), and both fleet flips, each hash-linked in the console History view.

### Hardened v2 run (governor `CDLSUKSZ…WRRO`, current code)

Approvals bind network, expiry (20,000-ledger window), per-fleet nonce and epoch. Expired, too-far, exact-threshold, replay and cancelled approvals all failed on-chain; a pending `payments` approval landed after `vaults` flipped (per-fleet nonce independence); rotation killed pending approvals; quorum rollback returned `vaults` to v1. Full table in `PROOFS.md`.

## The demo, scene by scene

![Proposal drawer with wrong-key rejection](readme-assets/proposal-drawer.png)

1. **The heist fails.** A wrong-seed pair and a single signer both try to approve an upgrade. Both are rejected. Nothing moves. There is no classic upgrade path for a stolen key to use.
2. **The save.** The real 2-of-3 approvals, signed off-browser so the seeds never touch the console, are pasted in and simulated first. Simulation passes only if both signatures verify.
3. **The flip.** Sign and submit. One write flips the fleet reference; every contract in the fleet runs v2 on its next call, state preserved for compatible storage layouts, the other fleet untouched. The real transaction hash lands in the console History.
4. **The proof.** Rotation and replay rejections from the proven run, each hash-linked to stellar.expert.

<p align="center"><img src="readme-assets/console-mobile.png" alt="Testudo console on mobile" width="320"></p>

## How it works

1. **Create a fleet.** `create_fleet` / `create_fleet_from_template` are gated by 2-of-3 ML-DSA-65 quorum approvals naming the fleet tag and the Wasm hash it starts on.
2. **Deploy instances.** Each contract instance references the fleet's shared executable. Instance state lives in the instance, not the code.
3. **Approve an upgrade.** Two of three signers sign a domain-separated payload binding governor address + fleet tag + target Wasm hash + nonce, off-chain. A single or duplicate signer is rejected on-chain.
4. **Flip.** Anyone submits the signed approvals; the governor verifies them on-chain and flips the reference in one write.
5. **Rotate the signer set.** Current quorum plus a countersignature from every new signer. Old signers stop working immediately.

A classic Stellar account only deploys instances and submits transactions. It cannot create fleets, upgrade code, or rotate the signer set.

## Architecture

![Testudo architecture](readme-assets/architecture.svg)

The design split is deliberate: the signers propose, the chain decides. Signature verification, domain checks, and the reference flip all happen inside the governor contract, so no server, console, or submitter needs to be trusted. The console is a static page that reads chain state over Soroban RPC and verifies every ledger row live; if RPC is unreachable it says so instead of showing cached claims.

### Stack

| Layer | Tech |
| :--- | :--- |
| **Contracts** | Rust / Soroban SDK, governor + fleet v1/v2 example contracts |
| **Post-quantum** | ML-DSA-65, verified on-chain via CAP-87 host functions |
| **Fleet mechanism** | CAP-85 executable references, one reference per fleet |
| **Signer** | `tools/pq-signer`, offline, seed never in browser or repo |
| **Console** | Static HTML, Freighter wallet connect, Soroban RPC live verification |
| **Hosting** | Vercel, testudo.iyforge.xyz |

## Sponsor features, and where they live

| Stellar feature | Where it does the work |
|---|---|
| **CAP-85 executable references** | The fleet mechanism itself, in `contracts/governor`: one reference per fleet, one write upgrades every instance. Without it, each contract needs its own upgrade transaction and partial-fleet states return. |
| **CAP-87 ML-DSA host functions** | On-chain verification of the 3,309-byte ML-DSA-65 signature inside the governor. Consensus-enforced, proven by the rejected transactions above. |
| **Soroban RPC** | Console live verification of every flip and rejection, plus simulation as the pre-submit gate. |
| **stellar.expert** | Every proof claim in this README links to the transaction or contract. |

## How to run

**Prerequisites:** Rust (stable, 2021 edition; contracts pin `soroban-sdk` 30.1.0), the Stellar CLI with CAP-85/CAP-87 testnet support, Node.js 18 or newer, and Python 3 only if you serve the console locally. **Environment variables: none required.** No secrets are needed to run the tests or the console; the testnet scripts generate their own throwaway keys locally into a gitignored folder and never print them.

```bash
git clone https://github.com/Olayeniii/testudo && cd testudo
cargo test -p testudo-governor        # 17/17 tests
stellar contract build
cargo build --release -p pq-signer    # off-chain ML-DSA-65 signer
node scripts/proof-v2.mjs             # fresh testnet deploy + hardened v2 proof suite
```

**Start the demo console** (no build step, no keys):

```bash
python3 -m http.server 8000 --directory console
# then open http://localhost:8000
```

Or use the live deployment: https://testudo.iyforge.xyz

The proof script deploys its own governor and fleets on testnet and runs single-signer, duplicate, non-member, replay, cross-action/tag, and rotation attacks against them (see PROOFS.md).

## Repository map

| Path | What lives there |
|---|---|
| `contracts/governor` | Fleet references, signer set, nonce. Verifies ML-DSA-65 quorum approvals, flips references, rotates the signer set. |
| `contracts/fleet-v1`, `contracts/fleet-v2` | Example fleet code. Same storage layout, counters survive the flip. |
| `contracts/vault-v1`, `contracts/vault-v2` | Thin native-XLM vault example (v2 adds admin pause), flipped under the governor on testnet. |
| Fleet templates (vaults, payments, game) | Quorum-gated template registry in the governor: approved code registered once, new fleets created from it under the same quorum. Treasury/NFT entries in the console are labelled demo presets. |
| `tools/pq-signer` | Off-chain signer. Single-use approvals bound to governor + tag + Wasm hash + nonce. |
| `console/index.html` | Static console: fleet state, proposal drawer, ledger verified live against RPC, wallet connect. |
| `scripts/` | Quorum, demo-fleet, and historical kill-gate/full-story/stress drivers against testnet. |
| `PROOFS.md` | Transaction evidence for every claim. |

Approval payloads are domain-separated per action (`create`, `upgrade`, `rotate`), so an approval for one action or fleet can never be reused for another.

## Security and trust model

Attacked hard on testnet; full results with transaction evidence in `PROOFS.md`.

- **Rejected on-chain:** wrong key, garbage signature, bit-flipped signature, cross-fleet reuse, cross-action reuse (all three directions), Wasm-hash swap, replay, attacker rotation, rotation to a garbage key, old signer after rotation, non-admin instance deploy.
- **Rejected in simulation:** duplicate, unknown, and invalid fleet tags; nonexistent Wasm even with a valid signature; truncated and oversized signatures.
- **Two breaks found by our own stress run and fixed:** rotation to a garbage key could brick the governor (now requires countersignatures from every new signer); empty or colon-containing fleet tags were accepted (now rejected).
- **Seed hygiene:** the ML-DSA seed never enters a browser, a server, or this repository. The console accepts a pasted signature only.
- **Submitter trust:** none needed. Anyone may submit validly signed approvals, but payload binding means they can only execute exactly what was signed.

![Keys view: no classic admin key](readme-assets/keys-view.png)

## A vault under the governor (native XLM on testnet)

The fleet examples above store a name and a counter. This one holds
money. `contracts/vault-v1` is a thin Soroban vault: users deposit
native XLM, the vault tracks per-user balances and a total, and
withdrawals pay out up to the tracked balance. Two vaults were
deployed against the governor's reference on testnet, funded with
native XLM on testnet (30 XLM in one, 7 XLM in the other), and flipped to
`contracts/vault-v2`, which adds an admin pause switch, by a 2-of-3
quantum-safe quorum in one write. Every balance was identical after
the flip, the pause blocked deposits on v2, and a withdrawal on v2
paid out. A wrong-key upgrade, a single-signer upgrade, and a replay
of the spent quorum all failed on-chain. Full hashes in PROOFS.md;
reproduce with `node scripts/vault.mjs`.

Honest note on this run: the proof governor above is a minimal governor with the same constructor, approval payloads, and create/upgrade interface as the governor in this repo; it is not the repo governor wasm itself. The vault contracts and their wasm hashes are the ones in `contracts/vault-v1` and `contracts/vault-v2`.

## Objections, answered honestly

**Isn't this just a multisig with extra steps?** A multisig still ends in classic keys that can be phished one by one and broken later by quantum computers. Testudo's upgrade path accepts no classic signature at all, and a 2-of-3 quorum moves a whole fleet atomically, which no per-contract multisig does.

**What if a signer key is lost?** 2-of-3 quorum tolerates one lost signer; the remaining two can rotate the set. Losing two is unrecoverable by design.

**Why testnet?** CAP-85 and CAP-87 are the mechanism; the build targets where they are live for this hackathon. Mainnet follows when the CAPs land there.

## Honest limits

- TTL expiry behaviour is untested live. Permissionless `extend_ttl` is proven; expiry itself takes roughly 600k ledgers to observe.
- A valid signer approving hostile-but-uploaded Wasm is signer intent, out of scope. Testudo guarantees only signed code runs, not that signed code is wise.
- Testnet only, example fleet contracts, no audit.

## Roadmap

- Timelock with cancel window for high-value fleets.
- Mainnet deployment once CAP-85 and CAP-87 are live there.
- More template archetypes (treasury, NFT collection) on the shipped template registry.

## For the judges

- Working product: live console, live demo fleet, flip shown in the recording, every claim a clickable transaction.
- Innovation: CAP-85 fleet references governed by CAP-87 ML-DSA verification, no classic key in upgrade authority.
- Market fit: multi-contract teams and treasury operators who already pay to protect upgrade authority.
- Code quality: 17/17 tests, quorum/stress suites reproducible from a fresh clone, two self-found breaks fixed and re-attacked.

## Builder

Built by **Ifeolayeni**, Founder and Builder at DESK, for Stellar Hacks: Full Orbit.

## Evidence files

- [`PROOFS.md`](PROOFS.md) — transaction evidence for every claim
- [`console/index.html`](console/index.html) — the static console, readable end to end

---

<div align="center">

Made for **Stellar Hacks: Full Orbit** — CAP-85 + CAP-87, wielded visibly.

**No admin key to steal.**

</div>

## License

MIT


## Operations runbook

- Signer ceremony: distinct people/devices per signer, offline seeds, verify pubkey hashes out of band, constructor and rotation countersignatures from every signer, threshold at least 2 with spare signer (2-of-3 minimum, 3-of-5 for treasury).
- Approvals expire (max 20,000 ledgers, ~28 hours at 5s per ledger), are network-bound, per-scope nonce, exact threshold. Leaked approval: quorum cancel_scope or rotate; rotation kills all pending.
- TTL: permissionless extend_all_ttl keeper (refs+governor only; fleet instance/Wasm TTLs checked separately) weekly, alert below 100k ledgers, fund keeper, restore archived entries before use. Instance/Wasm entries need their own checks.
- Rollback: quorum-sign previous Wasm hash (canary tag first, storage-layout check). No pause/admin escape by design; losing quorum is unrecoverable.
- Classic deployer only adds instances (registry capped); protect it, audit instances() before flips.
