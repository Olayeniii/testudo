# Testudo console spec — wallet connect + live flip (2026-12-23)

Exact interface for building the demo console against the governor
contract (`contracts/governor/src/lib.rs`, post-stress fixed code,
governor Wasm `8df8a9814cba1727efb6fc218244ce455714997c185fc7f9cde12bc9a7b26855`).
Testnet only, not audited. Demo fleet IDs: see `DEMO-FLEET.md`.

Network: Stellar testnet. RPC `https://soroban-testnet.stellar.org`.
SDK used by drivers: `@stellar/stellar-sdk` 16.4.1 (Node). Browser
equivalent: same SDK + a wallet kit (Freighter etc.) for the classic
transaction signature.

## The two signatures (do not confuse them)

1. **Classic Ed25519 transaction signature** — whoever submits/pays.
   For `upgrade`, `create_fleet`, `rotate_key`, `extend_ttl` there is
   NO `require_auth` in the contract: **any funded testnet account
   can submit**. Wallet connect therefore only needs any testnet
   account with XLM (friendbot-fundable). This signature authorizes
   nothing by itself.
2. **ML-DSA-65 approval signature** (3309 bytes) — the actual
   authorization, verified on-chain via CAP-87
   `env.crypto().ml_dsa_65_verify`. Produced off-chain by the holder
   of the 32-byte seed. **The seed must never be in the browser
   bundle, repo, or any shipped JS.** See "Safe demo signing route".

`deploy_fleet` is the exception: classic-admin gated
(`admin.require_auth()`), so only the admin account's wallet can
deploy new instances. Admin has NO upgrade/create/rotate authority.

## Governor methods

Types: `tag` = Soroban String, `wasm` = BytesN<32> (raw hash bytes,
ScVal bytes), `nonce` = u64, `signature` = BytesN<3309> (ScVal bytes),
`new_pubkey` = BytesN<1952> (ScVal bytes), `salt` = BytesN<32>.

| Method | Args (in order) | Returns | Auth |
|---|---|---|---|
| `__constructor` | `admin: Address, pq_pubkey: BytesN<1952>` | — | deployer |
| `create_fleet` | `tag, initial_wasm, nonce, signature` | `u64` next nonce | ML-DSA-65 approval |
| `deploy_fleet` | `tag, salt, name: String, initial_counter: u64` | `Address` instance | classic admin `require_auth` |
| `upgrade` | `tag, new_wasm, nonce, signature` | `u64` next nonce | ML-DSA-65 approval |
| `rotate_key` | `new_pubkey, nonce, signature, new_key_signature` | `u64` next nonce | current key signs + **new key countersigns** (proof of possession, stress fix 2026-12-23) |
| `extend_ttl` | `tag, threshold: u32, extend_to: u32` | `()` | permissionless |
| `nonce` | — | `u64` current nonce | view (simulate) |
| `admin` | — | `Address` | view |
| `fleets` | — | `Vec<String>` tags | view |
| `current_wasm` | `tag` | `Option<BytesN<32>>` | view |
| `pq_pubkey_sha256` | — | `BytesN<32>` SHA-256 of live approval pubkey | view |

Fleet instance methods (v1 and v2): `version() -> u32` (1 or 2),
`name() -> String`, `counter() -> u64`, `increment() -> u64`
(anyone), `extend_ttl(threshold: u32, extend_to: u32)`.
v2 only: `shield_status() -> String` = `"quantum-governed"` — calling
it successfully after a flip proves new code is live; on v1 it errors
(no such function). Console: show v1 instances as
`shield_status: — (v1)`, never fake it.

Events (topics in brackets): `FleetCreated[tag]{wasm,nonce}`,
`FleetDeployed[tag]{instance}`, `Upgraded[tag]{wasm,nonce}`,
`KeyRotated{new_pubkey_sha256,nonce}`, `TtlExtended[tag]{extend_to}`.
Ledger history in the console can be built from RPC `getEvents`
filtered to the governor contract ID, plus known proof txs.

## Approval payload byte format (exact)

Domain-separated per action. `governor` below is the contract ID
**strkey string** (56 chars, `C…`), UTF-8 bytes — not raw bytes.
`tag` is raw UTF-8. Wasm/pubkey are raw bytes. `nonce` is u64
**big-endian, 8 bytes**. Separators are single `:` (0x3A) bytes,
including the one inside the domain prefix.

```
upgrade: "testudo-upgrade-v1:"      || governor || ":" || tag || ":" || new_wasm[32]     || ":" || nonce_u64_be
create:  "testudo-create-fleet-v1:" || governor || ":" || tag || ":" || initial_wasm[32] || ":" || nonce_u64_be
rotate:  "testudo-rotate-key-v1:"   || governor || ":" || new_pubkey[1952]               || ":" || nonce_u64_be
```

ML-DSA context strings (FIPS 204 context parameter, distinct from the
payload prefix — both must match):
upgrade `testudo-upgrade-v1`, create `testudo-create-fleet-v1`,
rotate `testudo-rotate-key-v1`.

Nonce: one shared monotonic nonce across all three actions, starting
0, +1 per successful approval action. Approval must carry the
governor's **current** nonce (read `nonce()` immediately before
signing; if another approval lands first, re-sign — stale = BadNonce).
Failed/rejected attempts do NOT consume the nonce (stress-proven:
18 failed attacks, nonce unmoved). So a failed flip in the demo can
simply be retried with the same signed approval.

Binding consequences (all stress-proven live): an approval cannot be
replayed, reused across actions (create≠upgrade≠rotate), across tags,
across Wasm hashes, or across governors. Tags: 1–64 bytes, no `:`
(else `InvalidTag`).

## ML-DSA-65 signing details

- Algorithm: ML-DSA-65 (FIPS 204). Seed 32 bytes (hex file, 0600,
  `.local/` only). Public key 1952 bytes. Signature 3309 bytes.
  Deterministic signing (`sign_deterministic(payload, context)`).
- Reference signer: `tools/pq-signer` (Rust, `ml-dsa` crate).
  Build: `cargo build --release -p pq-signer` →
  `target/release/pq-signer`.
  ```
  pq-signer keygen <seed-file>                 # prints pubkey hex (3904 chars)
  pq-signer pubkey <seed-file>                 # prints pubkey hex
  pq-signer sign        <seed> <governor> <tag> <wasm-hash-hex> <nonce>   # upgrade sig hex (6618 chars)
  pq-signer sign-create <seed> <governor> <tag> <wasm-hash-hex> <nonce>   # create sig hex
  pq-signer sign-rotate <seed> <governor> <new-seed-file> <nonce>         # rotate sig hex
  ```
  Countersignature for `rotate_key`: run `sign-rotate` with the NEW
  seed as both signer and new-seed:
  `pq-signer sign-rotate <new-seed> <governor> <new-seed> <nonce>`.
- JS ScVal encoding (drivers' pattern):
  `xdr.ScVal.scvBytes(Buffer.from(sigHex, "hex"))`,
  `nativeToScVal(tag, {type:"string"})`,
  `nativeToScVal(BigInt(nonce), {type:"u64"})`.
- Tx flow: build invoke op → `prepareTransaction` (simulation fills
  footprint/fees; a bad approval fails HERE with a host error, before
  submission — console should surface that as "approval rejected in
  simulation, nothing submitted") → classic-sign (wallet) → send →
  poll `getTransaction` until SUCCESS/FAILED.
  Note: to get a real FAILED tx on-chain for the demo's "rejected"
  beat, simulation must be bypassed (drivers' `forcedFailure`:
  simulate the valid variant for footprint, submit invalid variant
  with that Soroban data). Normal console flow will not produce
  FAILED txs — rejected approvals stop at simulation. Decide which
  the demo wants; do not claim an on-chain failure if it was a
  simulation rejection.

## Error codes

Contract errors (`Error(Contract, #N)` in simulation):
`1 BadNonce` (stale/replayed approval), `2 FleetExists` (duplicate
tag), `3 UnknownFleet` (no such tag; also `extend_ttl`/`deploy_fleet`),
`4 InvalidTag` (empty, >64 bytes, or contains `:`).

Host errors (trap, not contract errors): invalid ML-DSA signature
(wrong key / garbage / bit-flipped / cross-action reuse) fails
`ml_dsa_65_verify`; truncated/oversized signature bytes fail at the
host (`WasmVm, InvalidAction` — argument must be exactly 3309 bytes);
upgrade/create to a nonexistent (never-uploaded) Wasm hash fails
`Storage, MissingValue` even with a valid signature, so a signer
cannot brick a fleet that way. Wasm must be uploaded
(`Operation.uploadContractWasm`) before it can be flipped to; the
demo v2 hash in DEMO-FLEET.md is already uploaded.

## What the console can do

Read-only, no wallet, no signer (simulate only):
- Governor state: `nonce()`, `fleets()`, `current_wasm(tag)` vs known
  v1/v2 hashes, `pq_pubkey_sha256()`, `admin()`.
- Fleet state: per instance `version()`, `name()`, `counter()`,
  `shield_status()` (v2 only).
- Ledger history: `getEvents` on governor + proof tx links
  (`https://stellar.expert/explorer/testnet/tx/<hash>`).

Wallet connect (any funded testnet account):
- Submit a flip/create/rotate tx carrying a PQ approval obtained via
  the signer route below; submit `extend_ttl`; `increment` instances.
- `deploy_fleet` only if connected wallet IS the admin account.

Needs the PQ signer (never in browser):
- Producing any approval signature. The console can display the exact
  payload parameters (governor, tag, wasm hash, nonce) and accept a
  signature; it must not hold the seed.

## Safe demo signing route (pick one, in order of preference)

1. **Paste-signature (simplest, recommended for demo):** console
   shows the pending approval (action, tag, wasm hash, nonce) and a
   paste field for the 6618-char signature hex. Operator runs
   pq-signer locally (seed stays on their machine), pastes hex,
   console builds + wallet-signs + submits. Honest on camera: "the
   quantum-safe approval is signed off-browser; the browser never
   holds the key."
2. **Local signer endpoint:** tiny localhost-only service wrapping
   pq-signer (`POST /sign {action,governor,tag,wasm,nonce}` →
   `{signature}`), bound to 127.0.0.1, run by the operator during
   recording. Console calls it only if reachable; otherwise falls
   back to paste. Never deploy this endpoint publicly — anyone who
   can call it can approve upgrades.
3. NOT acceptable: seed in env var shipped to browser, seed in repo,
   signing in JS with an embedded seed, or a hosted signing API with
   the demo seed. A signature is safe to share (single-use, bound to
   governor+tag+wasm+nonce); the seed is not.

## Live flip end-to-end (demo fleet, nonce starts at 2)

1. Console reads governor: nonce 2, vaults+payments on v1 hash,
   instances version 1, counters 101/102/103.
2. Operator signs vaults flip:
   `pq-signer sign .local/demo-a-seed.hex <governor> vaults <v2-hash> 2`
   (seed file stays local; exact governor/v2 hash in DEMO-FLEET.md).
3. Console: paste sig → build `upgrade("vaults", v2, 2, sig)` →
   simulate (must pass) → wallet-sign (any testnet account) → submit
   → poll SUCCESS. Return value = 3 (next nonce).
4. Console re-reads: vault-0/1/2 `version()=2`,
   `shield_status()="quantum-governed"`, counters unchanged;
   pay-0/1 still version 1 (isolation beat). Nonce now 3.
5. Optional second flip: sign payments at nonce 3, same flow →
   all five v2, nonce 4.
6. Rejected beat (any time, consumes no nonce): paste a signature
   made with a wrong seed / wrong nonce / for the other tag →
   simulation rejects → console shows rejection, state unchanged,
   nonce unchanged. Label it simulation-rejected unless using the
   forced-failure route for a real FAILED tx.

Reset for another take: flips are one-way per nonce but reversible
in effect — sign `upgrade(tag, v1_hash, current_nonce)` to flip back
to v1, or redeploy a fresh demo fleet with
`node scripts/demo-fleet.mjs` (~80s, new governor ID + new seed;
update DEMO-FLEET.md). Do not reuse an old signature after any
approval lands (nonce moved).


## QUORUM UPDATE 2026-12-24 — supersedes single-key ABI above
Fresh demo governor `CA4MUQMWZE3VUR7ZEY5GN5UU4SIT7L6A7K3QFDIE7G4TTK3MUFX3PFAF` nonce 4 threshold 2 signer_count 3.
Constructor (admin, Vec<pubkey>, threshold). Gated methods take
Vec<Approval{signature: BytesN<3309>, signer_index: u32}> — ScMap keys
alphabetical: signature first, then signer_index (wrong order = InvalidInput).
upgrade(tag,wasm,nonce,approvals); create_fleet same shape;
register_template(name,wasm,nonce,approvals);
create_fleet_from_template(tag,template,nonce,approvals);
rotate_signers(new_signers,new_threshold,nonce,approvals,countersignatures).
Views: threshold(), signer_count(), signer_set_sha256_view(), templates(), template_wasm(name).
Errors: 5 InvalidQuorum 6 InsufficientApprovals 7 DuplicateSigner 8 UnknownSigner 9 TemplateExists 10 UnknownTemplate.
Console flip: collect 2 paste-signatures with signer indices (demo a=0,b=1,c=2),
payloads unchanged for upgrade/create. Seeds never in browser.
