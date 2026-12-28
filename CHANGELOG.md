# Changelog

All notable changes to the **0AI Assurance Chain** (`0aid`) are documented in this file.

## `v2.3.0` (2026-12-27)

### Added
- **Snapshot State Sync Fast-Join (`GET /snapshot/latest` & `0aid node join --sync-from <rpc>`):**
  - Added `GET /snapshot/latest` RPC endpoint returning a deterministic, Ed25519-signed `LatestSnapshotBundle` (`chain_id`, `genesis_hash`, `height`, `block_hash`, `state_root`, `timestamp`, `snapshot`, `commit`, and `validator_set`).
  - Added `VerifyLatestSnapshotBundle`, `RestoreSnapshotSealed`, and `FetchLatestSnapshot` in `internal/chain/snapshot.go`, verifying `chain_id`, recomputed state root, Ed25519 snapshot signature, and attached BFT commit quorum signatures.
  - Extended `0aid node join` with `--sync-from <rpc_url>` (supporting both dev and mainnet sealed-key profiles) so new nodes atomically restore verified state and boot immediately at the synced height.
- **Dynamic P2P Peer Discovery & Peer Exchange (`GET /p2p/peers`, PEX, `0aid p2p peers`):**
  - Upgraded the thread-safe P2P peer book in `internal/chain/p2p.go` tracking `self`, `connected_count`, `configured_peers`, `discovered_peers` (deduplicated, self-excluded, capped at `MaxDiscoveredPeers = 64`), and per-peer `source` (`"configured"` | `"discovered"`), `connected`, and `last_seen` metadata.
  - Added periodic Peer Exchange (`ExchangePeers()`) over the P2P HTTP transport so nodes pointing at a single seed automatically discover and connect to the rest of the validator mesh.
  - Added `0aid p2p peers --rpc <url> [--json]` CLI subcommand.
  - Added Python SDK helpers `ChainRPCClient.p2p_peers()` and `ChainRPCClient.snapshot_latest()` (plus CLI commands `p2p-peers` and `snapshot-latest`) in `src/assurancectl/chain_rpc.py`.
- **Explorer Live SSE Auto-Reconnect, Peers Panel & Block Diff View:**
  - Upgraded `/explorer` SSE client on `/events` with exponential-backoff reconnection (`1s -> 2s -> 4s -> 8s -> max 15s`) and live status pill (`Live`, `Reconnecting (attempt N)...`, `Offline`).
  - Added **P2P Peers & Sync** card displaying self address, connected count, configured vs discovered peers, and per-peer status/source/last-seen columns.
  - Added **Live Block Diff** view showing height deltas, transaction counts, and `prev_state_root -> state_root` transitions as blocks stream in over SSE.

### Compatibility
- 100% pure Go stdlib (`go.mod` has zero third-party dependencies).
- 100% state-root backward compatible with existing `v2.2.0` chains (`0ai-mainnet-1` and `0ai-assurance-1`).

## `v2.2.0` (2026-12-27)
- Sealed-key transaction signing across all `0aid tx` and `0aid security` CLI subcommands.
- One-command `0aid node join` for joining existing networks with AES-256-GCM sealed validator keys.
- Published `0ai-mainnet-1` genesis, `SHA256SUMS.txt`, and Ed25519-signed genesis audit bundle.

## `v2.1.0` (2026-12-26)
- Live `version`/`commit` stamps, config-file & sealed-key `0aid node start`, deterministic `0aid genesis init`, and Ed25519-signed external audit bundles.

## `v2.0.0` (2026-12-25)
- Deterministic secrets (`0aid keys derive|seal|unseal`), config/genesis validation, 9 formal chain modules & invariants, registry summary, and external audit pipeline.
