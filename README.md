# Testudo

Quantum-safe fleet upgrade governor for Soroban. Your contract fleet
moves under one shield: one ML-DSA-65 approval upgrades all of them
atomically, or none of them move.

A leaked classic admin key can upgrade every vault at once. Testudo
removes that single point of failure: fleet contracts run code from a
CAP-85 executable reference owned by the governor, and the one write
that flips that reference is gated by an ML-DSA-65 (FIPS 204, CAP-87)
signature verified on-chain. There is no classic-key upgrade path.

## How it works

- The governor owns one CAP-85 executable reference entry per fleet
  tag. Instances deployed against `ExternalRef { owner: governor,
  tag }` run whatever Wasm that entry points at; flipping the entry
  upgrades the whole fleet in one write, state intact. Fleets under
  different tags are independent — flipping one never touches another.
- Creating a fleet, flipping a fleet, and rotating the approval key
  itself all require an ML-DSA-65 approval signature from the current
  key, verified on-chain (`ml_dsa_65_verify`, CAP-87). Approvals are
  domain-separated per action and bind governor + parameters + a
  shared monotonic nonce, so they cannot be replayed or reused across
  actions, tags, or governors.
- The classic (Ed25519) admin key only deploys new fleet instances.
  It cannot create a fleet, upgrade one, or rotate the approval key.
- TTL extension for reference entries and fleet instances is
  permissionless: anyone can pay to keep a fleet alive; extension
  cannot change what code runs.
- Typed events (`FleetCreated`, `FleetDeployed`, `Upgraded`,
  `KeyRotated`, `TtlExtended`) via `#[contractevent]`.

Status: testnet only, not audited. See PROOFS.md for the live testnet
proofs: the Dec 23 kill-gate run (5-contract fleet, rejected wrong-key
attempt, atomic v1 → v2 flip) and the hardened full-story run (two
fleets, cross-fleet isolation, key rotation, old key rejected, TTL
extension).

## Layout

- `contracts/governor` — owns the reference entries, stores the
  ML-DSA-65 verifying key; `create_fleet`, `upgrade`, and `rotate_key`
  verify PQ approvals before acting; `deploy_fleet` is classic-admin
  gated; `extend_ttl` is permissionless.
- `contracts/fleet-v1`, `contracts/fleet-v2` — demo fleet instance
  (name + counter state; v2 adds `shield_status`; both expose
  permissionless `extend_ttl`).
- `tools/pq-signer` — off-chain ML-DSA-65 keygen/sign mirroring the
  governor payload formats (`sign`, `sign-create`, `sign-rotate`).
- `scripts/full-story.mjs` — end-to-end testnet driver for the
  hardened governor (fresh deployment each run).
- `scripts/killgate.mjs` — original kill-gate driver (pre-hardening
  governor API; kept for the recorded gate run, superseded by
  full-story).
- `.local/` — local-only secrets (gitignored, never commit/push).

## Reproduce

```bash
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
cd ~/workspace/testudo
cargo test -p testudo-governor        # unit tests
stellar contract build                # governor + fleet v1/v2 Wasm
cargo build --release -p pq-signer
npm install
NODE_USE_ENV_PROXY=1 node scripts/full-story.mjs
```
