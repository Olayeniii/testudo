# Testudo

**One stolen admin key should not be able to upgrade every contract you run. Testudo removes that key.**

If you operate many Soroban contracts, upgrade authority usually sits in one classic admin key. Leak that key, get phished, or lose a laptop, and whoever holds it can point your whole fleet at hostile code. Testudo is an upgrade governor with no classic admin key anywhere: every contract in a fleet points at one shared executable reference, and flipping that reference only happens with a valid ML-DSA-65 signature verified on-chain. One quantum-safe approval upgrades the whole fleet together, or none of them move.

## Who this is for

- **Multi-contract protocol teams** shipping vaults, payments, and market contracts that must upgrade together, without partial-fleet states and without one hot key holding the whole protocol.
- **Treasury operators** whose contracts custody funds and who need upgrade authority that survives a leaked laptop, a phished signer, and eventually a quantum computer.
- **Upgrade admins** who today hold the classic key personally and carry that risk alone. Testudo moves authority to an offline post-quantum signer: approvals are single-use, bound to one fleet and one target, and anyone can submit them, so the signer never needs to be online.

These operators already pay for multisigs, timelocks, and key-management ceremony to protect exactly this authority. Testudo sells the removal of the weakest link in that ceremony: the classic key itself, plus atomic fleet-wide upgrades in one write instead of one transaction per contract.

Built on Stellar testnet with **CAP-85 executable references** (the shared fleet reference) and **CAP-87 ML-DSA host functions** (on-chain post-quantum signature verification).

## Try it

Three labelled runs appear below. They are three separate testnet governors; do not read one run's transactions as another's.

- **Console:** https://testudo.iyforge.xyz — replays the proven full-story run, and can flip the live demo fleet with a connected testnet wallet plus a pasted off-browser signature.
- **Proven full-story run:** governor [`CBXIJWXYB3FSBZ4MZ2RHG44TR4K3CGDTOXLWAOHKF3XSAGW4RFTAX5EY`](https://stellar.expert/explorer/testnet/contract/CBXIJWXYB3FSBZ4MZ2RHG44TR4K3CGDTOXLWAOHKF3XSAGW4RFTAX5EY). This is the run the console ledger shows: vaults flipped to v2, key rotated A to B, payments flipped to v2, rejections in between.
- **Stress run:** governor [`CCHN3LX2A23USZZI7GMPUHS35B6JP4JZWQ6USOQB3IJLP4YL6ZOFROZ3`](https://stellar.expert/explorer/testnet/contract/CCHN3LX2A23USZZI7GMPUHS35B6JP4JZWQ6USOQB3IJLP4YL6ZOFROZ3). The proof table below is from this run, on the fixed code.
- **Live demo fleet:** governor [`CCYTB3YFMGND2R7G27PS34RXPCQVDOQ4FYGAT4W3OTWRFGUII73NYWF7`](https://stellar.expert/explorer/testnet/contract/CCYTB3YFMGND2R7G27PS34RXPCQVDOQ4FYGAT4W3OTWRFGUII73NYWF7). Fresh fleet, `vaults` (3 contracts) and `payments` (2 contracts) both on v1 with v2 uploaded. It has no flip yet by design: the flip happens live in the recording, so its history starts empty.

## Proof, not promises

### Stress run (governor `CCHN3LX2…OFROZ3`)

Every claim in this table is a real testnet transaction from the stress run, on the fixed code. Click through.

| What happened | Result | Transaction |
|---|---|---|
| Wrong-key ML-DSA approval submitted | Rejected on-chain, fleet stayed v1 | [tx](https://stellar.expert/explorer/testnet/tx/ae81d8125255cfe43eb0dc262e8098ffc672b8cbf5ff321f1ca26f5ffaf1bf6b) |
| Garbage (all-zero) signature | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/c72aa0d0b2765373813a3733832a9fb62231651b5c1ba60b274251cc0698196b) |
| Approval for `vaults` replayed against `payments` | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/ce781ebdfb068b7acc192ca9fbf9e96d96234dc347510781d104dd7c859892b4) |
| Spent approval replayed | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/0af6e0deb39e837f7f96d4cc763ec324a83d196f44c53679d57293134df7dd5c) |
| Attacker tries to rotate the approval key | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/d7bdf5a659808bdd2a6cc25d0ffa547770d194ee407dca6433bcd7d461c1f0d4) |
| Valid approval flips `vaults` v1 → v2 | All 3 contracts moved together, state intact, `payments` untouched | [tx](https://stellar.expert/explorer/testnet/tx/e6d966952f088d777780b433ac3e362f640af6dd8b4a61aa28a133d26e9d1622) |
| Key rotation A → B, dual-signed | Succeeded; old key dead immediately | [tx](https://stellar.expert/explorer/testnet/tx/82d43bfee4f0a17059b782c1121e2d09d7d51f3a88c6a9dbd63a1c7264df089d) |
| Old key tries to upgrade after rotation | Rejected on-chain | [tx](https://stellar.expert/explorer/testnet/tx/154ce095b1707f7c2ff30aa5c9462b3bbb17770dd9ecec8f6764ba973a03d7c9) |
| New key flips `payments` v1 → v2 | Succeeded | [tx](https://stellar.expert/explorer/testnet/tx/b4591a30ce973e4f8c1c611540c7388ba9d2751592ff7e7bd4514eae7d8a74a5) |

18 failed attacks in a row did not move the approval nonce. The next legitimate approval landed at the same nonce.

### Proven full-story run (governor `CBXIJWXY…AX5EY`)

The console ledger replays this earlier run from its starting point (vaults v2, payments proposal open on v1): wrong-key, attacker-rotation, and old-key rejections, key rotation A to B, and both fleet flips, each hash-linked in the console History view.

### Live demo fleet (governor `CCYTB3YF…NYWF7`)

Fresh fleet for the recording. No flip yet by design; the video flips it live, so do not expect the proof transactions above under this governor.

## How it works

```
        ML-DSA-65 approval (signed off-chain, seed never leaves signer)
                              |
                              v
  +---------------------  GOVERNOR  ----------------------+
  |  verifies signature on-chain (CAP-87 host function)   |
  |  checks domain, fleet tag, Wasm hash, nonce           |
  |  flips ONE executable reference (CAP-85)              |
  +------------------------+------------------------------+
                           |
              +------------+------------+
              v                         v
        fleet "vaults"            fleet "payments"
        3 contracts               2 contracts
        all move together         flip separately
```

1. **Create a fleet.** `create_fleet` is gated by an ML-DSA-65 approval naming the fleet tag and the Wasm hash it starts on.
2. **Deploy instances.** Each contract instance references the fleet's shared executable. Instance state (counters, balances, storage) lives in the instance, not the code.
3. **Approve an upgrade.** The signer signs a domain-separated payload binding governor address + fleet tag + target Wasm hash + nonce. The seed never enters a browser or a server.
4. **Flip.** Anyone can submit the signed approval; the governor verifies it on-chain and flips the reference in one write. Every instance in the fleet runs the new code on its next call, state intact. Other fleets do not move.
5. **Rotate the key.** Rotation needs the current key's signature plus a countersignature from the new key (proof of possession), so a typo cannot brick the governor. The old key stops working immediately.

There is no classic-key upgrade path to fall back to, phish, or leak. A classic Stellar account only deploys instances; it cannot create fleets, upgrade code, or rotate the approval key.

## Where the Stellar tools do the work

- **CAP-85 executable references** are the fleet mechanism itself: one reference per fleet, one write upgrades every instance. Without it, each contract would need its own upgrade transaction and partial-fleet states.
- **CAP-87 ML-DSA host functions** verify the 3,309-byte ML-DSA-65 signature inside the governor contract. The post-quantum check is not a server promise; it is consensus-enforced, and the rejected transactions above prove it.
- **Soroban RPC + stellar.expert** power the console's live verification: every ledger row is checked against chain state, not cached claims.

## Quickstart

```bash
git clone <repo-url> testudo && cd testudo
cargo test -p testudo-governor        # 21/21
stellar contract build
cargo build --release -p pq-signer    # off-chain ML-DSA-65 signer
node scripts/stress.mjs               # fresh testnet deploy + full attack suite
```

The stress script deploys its own governor and fleets on testnet and runs every attack in the table above against them. Secrets are generated locally into a gitignored folder and never printed.

## Architecture

| Piece | Role |
|---|---|
| `contracts/governor` | Holds fleet references, approval pubkey, nonce. Verifies ML-DSA-65 approvals, flips references, rotates keys. |
| `contracts/fleet-v1`, `contracts/fleet-v2` | Example fleet code. Same storage layout, different version behaviour, counters survive the flip. |
| `tools/pq-signer` | Off-chain signer. Produces single-use approvals bound to governor + tag + Wasm hash + nonce. |
| Console | Static web UI: fleet state, proposal drawer, ledger of flips and rejections verified live against RPC, wallet connect for submission. |

Approval payloads are domain-separated per action (`create`, `upgrade`, `rotate`), so an approval for one action or fleet can never be reused for another. The nonce only advances after successful verification, so failed attacks cannot grief legitimate approvals.

## Security

Attacked hard on testnet; full results with transaction evidence in `PROOFS.md`.

- **Rejected on-chain:** wrong key, garbage signature, bit-flipped signature, cross-fleet reuse, cross-action reuse (all three directions), Wasm-hash swap, replay, attacker rotation, rotation to a garbage key, old key after rotation, non-admin instance deploy.
- **Rejected in simulation:** duplicate/unknown/invalid fleet tags, nonexistent Wasm even with a valid signature, truncated and oversized signatures.
- **Two breaks found by our own stress run and fixed:** rotation to a garbage key could brick the governor (now requires new-key countersignature); empty or colon-containing fleet tags were accepted (now rejected).
- **Honest limits:** TTL expiry behaviour is untested live (permissionless `extend_ttl` is proven; expiry itself takes ~600k ledgers). A valid signer approving hostile-but-uploaded Wasm is signer intent, out of scope. Anyone may submit a validly signed approval, but payload binding means they can only execute exactly what was signed.

## Roadmap

- M-of-N ML-DSA approvals for teams that want threshold authority.
- Mainnet deployment once CAP-85/CAP-87 are live there.
- Fleet templates for common contract families.

## License

MIT
