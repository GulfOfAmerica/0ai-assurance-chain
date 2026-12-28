# Changelog

All notable changes to the **0AI Assurance Chain** (`0aid`) are documented in this file.

## `v3.0.0` (2026-12-27)

### Added
- **Portable Cross-Chain BFT Light-Client Assurance Proofs (`internal/chain/federation.go`):**
  - Added self-contained `LightClientAssuranceProof` (schema `3.0`) anchoring an on-chain assurance object (`block_header`, `attestation`, `service`, `policy`, or `tx`) to a finalized BFT block header, normalized validator set (`validator_set_hash`, `total_voting_power`, `quorum_voting_power`), >= 2/3+1 Ed25519 BFT commit certificate, canonical subject digest, and transaction Merkle inclusion proof (`TxMerkleProof`).
  - Added pure-Go offline verifier `VerifyAssuranceProof(proof, trusted)` rejecting tampered headers, tampered subject payloads, tampered Merkle steps, duplicate validator signatures, unknown validators, missing commits, and < 2/3+1 quorum voting power.
  - Added `GET /light-client/proof` (supporting `height`, `tx_hash`, `attestation_id`, `service_id`/`model_id`, and `policy_id`).
- **Multi-Chain Federation Registry & On-Chain Proof Verification (`internal/chain/federation.go`, `types.go`, `state.go`, `receipts.go`):**
  - Added optional `omitempty` state fields `FederatedChains` and `FederatedProofs` on `ChainState` and `StateRoot()` with 100% backward-compatible state roots for live `0ai-mainnet-1` and `0ai-assurance-1` clusters.
  - Added `federation_register_chain` (active, non-jailed validator authorized; registers/updates a trusted peer 0AI chain's validator set and quorum policy) and `federation_submit_proof` (permissionless relayer submission with on-chain BFT quorum verification, duplicate `proof_id` anti-replay, and monotonic height enforcement).
  - Added structured receipt events (`federation_chain_registered`, `federation_proof_verified`) and read-only RPC endpoints `GET /federation/chains` and `GET /federation/proofs` (with optional `chain_id` filter).
- **CLI, Python SDK & Live Explorer (`cmd/0aid/federation.go`, `node.go`, `proof.go`, `src/assurancectl/chain_rpc.py`, `internal/chain/explorer.go`):**
  - Added `0aid light-client proof|verify` (and `0aid proof export|verify-crosschain` aliases), `0aid federation chains|proofs`, and sealed-key-compatible `0aid tx federation-register` and `0aid tx federation-submit-proof` (supporting `--sealed-key` and `--passphrase-file` / `--seal-passphrase-file`).
  - Added Python SDK methods `light_client_proof()`, `federation_chains()`, and `federation_proofs(chain_id=None)` with CLI subcommands and unit tests.
  - Added a **Multi-Chain Federation & Light-Client Proofs** card to `/explorer` displaying registered peer chains, verified cross-chain proofs, and one-click latest BFT light-client proof inspection and JSON download.

### Verification
- **286** Go `-race` tests pass and **237** Python tests pass; `GOOS=windows GOARCH=amd64 go build ./...` compiles cleanly; `go.mod` remains pure Go standard library; offline `0ai-mainnet-1` genesis audit bundle verification passes with 100% state-root backward compatibility.

## `v2.6.0` (2026-12-27)

### Added
- **Dual-Signed Live Validator Consensus Key Rotation (`internal/chain/key_rotation.go`, `types.go`, `state.go`, `modules.go`, `consensus.go`):**
  - Added transaction type `rotate_validator_key` (`RotateValidatorKeyPayload`) requiring dual Ed25519 proof of possession of both the outgoing active consensus key (transaction signature) and the incoming consensus key (`new_key_proof` over domain-separated `ValidatorKeyRotationProofMessage`).
  - Added optional `ValidatorKeyRotations` (`omitempty`) on `ChainState` and `StateRoot()` so existing `v2.2.0`–`v2.5.0` chains preserve 100% identical state roots, plus `staking` module invariant enforcement guaranteeing all active validators hold unique, valid 64-hex Ed25519 consensus keys.
  - Enabled seamless post-rotation block proposal, BFT precommit voting, and `VerifyChain` replay under rotated consensus keys while preserving permanent validator identity (`val.Address`).
  - Added `GET /validators/key-rotations`, sealed-key-compatible `0aid tx rotate-validator-key` (`--sealed-key`/`--key-file` + `--new-sealed-key`/`--new-key-file`), and Python SDK `ChainRPCClient.validator_key_rotations()` / `validator-key-rotations` CLI subcommand.
- **Pluggable External Signer Protocol (`internal/chain/signer.go`, `cmd/0aid/signer.go`):**
  - Added the `ConsensusSigner` interface (`LocalSigner` default + `SocketSigner` over newline-delimited JSON RPC on Unix domain sockets with 5s read/write deadlines and local Ed25519 verification).
  - Added `SignerServer` and CLI `0aid signer serve --socket <path> --sealed-key <path> --passphrase-env <VAR>` binding a `0600` Unix domain socket with stale-socket cleanup and graceful removal on shutdown.
  - Wired `ConsensusSigner` across block signing, BFT precommit voting, snapshot signing, and checkpoint signing, added `--signer-socket` to `0aid node start` and `signer_socket` to `ValidatorNodeConfig` (satisfying mainnet key guardrails with zero key material on the node process), and exposed `signer_backend` on `GET /status`.
- **Sentry Node Architecture (`internal/chain/p2p.go`, `node.go`, `config.go`):**
  - Added `NodeRole` (`validator`, `sentry`, `full`) plus `--role`, `--private-peers`, and `--disable-pex` on `0aid node start`, `0aid config init`, `ServeOptions`, and `ValidatorNodeConfig`.
  - Enforced that `sentry` and `full` nodes never propose blocks or cast BFT precommit votes while continuing to sync blocks, serve RPC/Explorer, and relay transactions.
  - Filtered all `private_peers` out of public `GET /p2p/peers`, `/p2p/handshake`, and `ExchangePeers()` PEX gossip, and exposed `node_role` and `pex_enabled` on `GET /status` and `GET /p2p/peers`.
- **Explorer Upgrades (`/explorer`):**
  - Added live `Role` and `Signer` header badges and a **Validator Key Rotations (`/validators/key-rotations`)** table on the Validators tab (zero `innerHTML`, passes `node --check`).

### Verification
- **282** Go `-race` tests pass and **236** Python tests pass; `GOOS=windows GOARCH=amd64 go build ./cmd/0aid` compiles cleanly; `go.mod` remains pure Go standard library; offline `0ai-mainnet-1` genesis audit bundle verification passes with 100% state-root backward compatibility.

## `v2.5.0` (2026-12-27)

### Added
- **Governance-Scheduled On-Chain Upgrades (`internal/chain/upgrade.go`, `governance.go`, `modules.go`):**
  - Added `UpgradePlan` (`name`, `target_version`, `upgrade_height`, `info`, `checksum`, `proposal_id`, `scheduled_at_height`, `executed_at_height`, `status`) and optional `ActiveUpgradePlan` / `UpgradeHistory` fields on `ChainState` with `omitempty` so pre-`v2.5.0` states compute 100% identical state roots.
  - Extended governance proposals with executable actions `schedule_upgrade` (validating `upgrade_height > current_height`, non-empty name/target version, single active plan) and `cancel_upgrade` (archiving the active plan to `UpgradeHistory` with `status: "canceled"`), plus `governance` module invariant checks for `ActiveUpgradePlan`.
- **Deterministic Coordinated Halt & Seamless Post-Upgrade Resume (`node.go`, `p2p.go`, `store.go`, `checkpoint.go`):**
  - Added `UpgradeHaltError` and `Node.UpgradeHaltRequired()`: once `state.Height >= plan.UpgradeHeight`, nodes running a non-matching binary version refuse block production and precommit voting, emit `upgrade_halt` SSE once per halt, and expose `upgrade_halt_required: true` on `GET /status` and `halt_required: true` on `GET /upgrade/plan`.
  - When restarted on a binary matching `target_version`, `CompleteActiveUpgrade()` deterministically marks the plan `executed`, archives it to `UpgradeHistory`, clears `ActiveUpgradePlan`, emits `upgrade_completed` SSE, and resumes block production with identical state roots across all validators and offline `VerifyChain` replay.
- **RPC, CLI, Python SDK & Explorer:**
  - Added `GET /upgrade/plan`, CLI `0aid upgrade plan --rpc <url> [--json]`, governance flags on `0aid tx gov-propose`, and dedicated sealed-key-compatible `0aid tx upgrade-propose` / `0aid tx upgrade-cancel` subcommands.
  - Added Python SDK `ChainRPCClient.upgrade_plan()` and `upgrade-plan` CLI subcommand in `src/assurancectl/chain_rpc.py`.
  - Added an **Upgrade Plan (`/upgrade/plan`)** panel with halt-status badge and upgrade history table to `/explorer` (zero `innerHTML`, passes `node --check`).

### Fixed
- **Deterministic Signature Mutation in `TestVerifyCheckpointRejectsTampering`:** Eliminated the 1-in-256 random-byte collision when mutating the trailing signature hex byte in `internal/chain/checkpoint_test.go`.

### Verification
- **276** Go `-race` tests pass and **235** Python tests pass; `go.mod` remains pure Go standard library; offline `0ai-mainnet-1` genesis audit bundle verification passes with 100% state-root backward compatibility.

## `v2.4.0` (2026-12-27)

### Fixed
- **P2P Peer Connection Tracking (`SyncFromPeers`):** Preserved `connected: true`, peer `source` (`configured` vs `discovered`), and updated `last_seen` when `SyncFromPeers()` refreshes `/p2p/info` (marking `connected: false` only on dial/sync failure), fixing the `GET /p2p/peers` `connected_count` drop observed on live `0ai-mainnet-1` validators.

### Added
- **Dynamic Fee Market, Priority-Fee Mempool Ordering & Fee Burn / Validator Tip Split:**
  - Added optional `priority_fee` (`omitempty`) to `Transaction` and canonical `txSignDoc` (preserving 100% backward-compatible transaction hashes, signatures, and state roots for `priority_fee == 0` legacy transactions) plus `--priority-fee` on `0aid tx` and `0aid security`.
  - Added deterministic `OrderMempoolForBlock()` ordering candidate mempool transactions by `PriorityFee` descending, `Fee` descending, `Nonce` ascending per sender (never allowing nonce `N+1` ahead of `N`), and `Hash` ascending.
  - Added `ComputePriorityFeeSplit()` (20% burned tracked in `ChainState.BurnedFees` with `omitempty`, 80% validator proposer tip routed in `EndBlockStaking`) with full supply conservation and `CheckInvariants` health.
  - Added `GET /fees`, CLI `0aid fees --rpc <url> [--json]`, and Python SDK `client.fees()` / `fees` CLI subcommand.
- **Persistent Transaction Receipt & Event Index (`GET /txs/<hash>/receipt`):**
  - Added `TxReceipt` and `TxEvent` in `internal/chain/receipts.go` containing execution status, block height/hash, tx index, fee/priority_fee/burned_fee/validator_tip breakdown, structured events, and the block's `TxMerkleProof`.
  - Persisted receipts atomically to `receipts/<tx_hash>.json` alongside committed blocks without altering `state.json` or block/state hashes, with automatic historical block fallback + backfill for pre-`v2.4.0` transactions.
  - Added `GET /txs/<hash>/receipt`, CLI `0aid tx receipt <hash> --rpc <url> [--json]`, and Python SDK `client.tx_receipt(tx_hash)` / `tx-receipt` CLI subcommand.
- **Explorer Upgrades (`/explorer`):**
  - Added a **Fee Market** summary card pulling from `GET /fees` (`current_base_fee`, `suggested_priority_fee`, `burned_fees`, burn/tip bps).
  - Added a **Tx Receipt Lookup** panel calling `GET /txs/<hash>/receipt` and displaying status, block height, fee/tip/burn breakdown, structured events, and Merkle proof root (zero `innerHTML`).

### Verification
- **270** Go `-race` tests pass and **234** Python tests pass; `go.mod` remains pure Go standard library; offline `0ai-mainnet-1` genesis audit bundle verification passes with 100% state-root backward compatibility.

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
