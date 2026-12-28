# 0AI Assurance Chain Roadmap

This roadmap covers the next five engineering milestones after [`v2.2.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v2.2.0) (`fe04efd`). Each milestone ships as a tagged release with the five GitHub Actions workflows green (`CI`, `Release`, `Coverage`, `Lint and Python matrix`, `External Audit`), the Go `-race` suite and Python suite passing, and zero third-party Go dependencies.

Baseline at `v2.2.0`: 9 formal chain modules, AES-256-GCM sealed-key validator startup and transaction signing, one-command `0aid genesis init` and `0aid node join`, signed snapshots with `0aid node sync-snapshot`, a `GET /p2p/peers` listing, Merkle inclusion proofs and BFT light-client verification, and Ed25519-signed external audit bundles. The published `0ai-mainnet-1` genesis is in [`networks/mainnet/`](networks/mainnet).

## `v2.3.0` — State Sync, Snapshot Fast-Join & Peer Discovery

- `0aid node join --sync-from <rpc>`: download the latest signed snapshot from a live peer, verify it against the BFT checkpoint and genesis hash, restore it, and replay subsequent blocks before the node serves traffic. Builds on the existing `0aid node sync-snapshot` path and folds it into the join flow.
- Dynamic P2P peer gossip and exchange: peers advertise and exchange known peer addresses, extending the current `GET /p2p/peers` listing so nodes discover the validator set without a fully static `--peers` list.
- Explorer: live SSE auto-reconnect for `/events`, plus a block diff view that shows state changes between consecutive blocks.
- Acceptance: a fresh node joins `0ai-mainnet-1` from a snapshot and reaches the same state root as the existing validators; peer exchange populates `GET /p2p/peers` from a single seed.

## `v2.4.0` — Dynamic Fee Market, Mempool Prioritization & Tx Receipts

- Priority-fee mempool ordering: transactions are ordered by fee within deterministic tie-breaking rules so every validator builds the same block.
- Persistent transaction receipt and event index: `GET /txs/<hash>/receipt` returns execution status, emitted events, and the Merkle inclusion proof in one response.
- Configurable fee split between fee burn and validator tip, recorded in chain parameters and exposed through `GET /params`.
- Acceptance: receipts verify offline against the block Merkle root; fee accounting conserves total supply across burn and tip.

## `v2.5.0` — Governance-Scheduled Chain Upgrades

- On-chain `upgrade_plan` governance proposals that schedule a named upgrade at a future `upgrade_height`.
- `GET /upgrade/plan` exposes the scheduled plan, target version, and activation height.
- Deterministic halt at `upgrade_height` so validators switch binaries together without a fork.
- Acceptance: a 7-validator localnet halts at the scheduled height on every node, restarts on the new binary, and continues with an unchanged state root.

## `v2.6.0` — Validator Key Rotation, External HSM/KMS Signer & Sentry Nodes

- Dual-signed `rotate_validator_key` transaction, signed by both the outgoing and incoming validator keys, so rotation cannot be performed by a stolen old key alone.
- Pluggable external signer protocol over a Unix socket, with KMS and HSM backends, so consensus signing keys need not be loaded into the node process.
- Sentry-node deployment: separate public RPC/P2P sentry nodes from validator nodes for DDoS-resilient mainnet validators.
- Acceptance: rotation preserves voting power and validator identity continuity; a validator signs blocks through the external signer; sentries proxy traffic while validators accept connections only from their sentries.

## `v3.0.0` — Cross-Chain Assurance Proofs & Multi-Chain Federation

- Portable export of a BFT light-client header plus Merkle inclusion proof: `0aid proof export` and `0aid proof verify-crosschain`.
- Federated multi-chain AI assurance registry verification, so a service's registry, attestation, and policy status anchored on one 0AI chain can be verified by another.
- Acceptance: a proof exported from `0ai-mainnet-1` verifies offline on an independent verifier using only the trusted checkpoint and genesis hash.

## Shipped History (`v1.0.0`–`v2.2.0`)

| Release | Highlights |
| --- | --- |
| [`v1.0.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.0.0) | Initial 0AI Assurance Network appchain (`0aid`) |
| [`v1.1.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.1.0) | Embedded pure-Go web block explorer, read-only proxy CLI, multi-platform release workflow |
| [`v1.1.1`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.1.1) | Explorer fix for embedded metrics JavaScript newline escaping |
| [`v1.2.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.2.0) | RPC hardening and hash-only CVD scope registry |
| [`v1.3.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.3.0) | Critical-CVD release gating, security posture, and `0aid security` CLI |
| [`v1.4.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.4.0) | Double-sign slashing, jailing, and live SSE event stream |
| [`v1.5.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.5.0) | Transaction Merkle inclusion proofs, BFT light-client verification, and `0aid proof` CLI |
| [`v1.6.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.6.0) | M-of-N multisig vaults and portable BFT-signed checkpoints |
| [`v1.7.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.7.0) | Staking delegation, unbonding queue, and block-fee rewards |
| [`v1.8.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.8.0) | HMAC-SHA256 signed webhook alerts and delivery status |
| [`v1.9.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v1.9.0) | Assurance policy engine, transaction CLI parity, and `0aid bench` |
| [`v2.0.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v2.0.0) | Deterministic secrets, config/genesis validation, modules and invariants, registry summary, external audit pipeline |
| [`v2.1.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v2.1.0) | Live version/commit stamps, config and sealed-key node start, deterministic genesis init, Ed25519-signed audit bundles |
| [`v2.2.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v2.2.0) | Sealed-key transaction signing across all CLI subcommands and one-command `0aid node join` |
