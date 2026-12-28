# 0AI Assurance Chain Roadmap

This roadmap covers the next two engineering milestones after [`v2.5.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v2.5.0). Each milestone ships as a tagged release with the five GitHub Actions workflows green (`CI`, `Release`, `Coverage`, `Lint and Python matrix`, `External Audit`), the Go `-race` suite and Python suite passing, and zero third-party Go dependencies.

Baseline at `v2.5.0`: governance-scheduled on-chain upgrades with coordinated halt height (`GET /upgrade/plan`, `0aid upgrade plan`, `0aid tx upgrade-propose`/`upgrade-cancel`), 9 formal chain modules, AES-256-GCM sealed-key validator startup and transaction signing, one-command `0aid genesis init` and `0aid node join --sync-from <rpc>` snapshot fast-join (`GET /snapshot/latest`), dynamic P2P peer discovery & PEX (`GET /p2p/peers`, `0aid p2p peers`), dynamic fee market with priority-fee mempool ordering and 20%/80% burn/tip split (`GET /fees`, `0aid fees`, `--priority-fee`), persistent transaction receipt & event index (`GET /txs/<hash>/receipt`, `0aid tx receipt`), Explorer Fee Market + Tx Receipt Lookup + live SSE auto-reconnect, Merkle inclusion proofs and BFT light-client verification, and Ed25519-signed external audit bundles. The published `0ai-mainnet-1` genesis is in [`networks/mainnet/`](networks/mainnet).

## Next Up: `v2.6.0` — Validator Key Rotation, External HSM/KMS Signer & Sentry Nodes

- Dual-signed `rotate_validator_key` transaction, signed by both the outgoing and incoming validator keys, so rotation cannot be performed by a stolen old key alone.
- Pluggable external signer protocol over a Unix socket, with KMS and HSM backends, so consensus signing keys need not be loaded into the node process.
- Sentry-node deployment: separate public RPC/P2P sentry nodes from validator nodes for DDoS-resilient mainnet validators.
- Acceptance: rotation preserves voting power and validator identity continuity; a validator signs blocks through the external signer; sentries proxy traffic while validators accept connections only from their sentries.

## `v3.0.0` — Cross-Chain Assurance Proofs & Multi-Chain Federation

- Portable export of a BFT light-client header plus Merkle inclusion proof: `0aid proof export` and `0aid proof verify-crosschain`.
- Federated multi-chain AI assurance registry verification, so a service's registry, attestation, and policy status anchored on one 0AI chain can be verified by another.
- Acceptance: a proof exported from `0ai-mainnet-1` verifies offline on an independent verifier using only the trusted checkpoint and genesis hash.

## Shipped History (`v1.0.0`–`v2.5.0`)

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
| [`v2.3.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v2.3.0) | Snapshot state-sync fast-join (`GET /snapshot/latest`, `0aid node join --sync-from`), dynamic P2P peer discovery & PEX (`GET /p2p/peers`, `0aid p2p peers`), and Explorer live SSE reconnect with block diff view |
| [`v2.4.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v2.4.0) | `SyncFromPeers()` `connected_count` fix, dynamic fee market (`GET /fees`, `0aid fees`), priority-fee mempool ordering with 20%/80% burn/tip split (`--priority-fee`), persistent tx receipt & event index (`GET /txs/<hash>/receipt`, `0aid tx receipt`), and Explorer Fee Market + Tx Receipt Lookup panels |
| [`v2.5.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v2.5.0) | Governance-scheduled on-chain upgrades (`schedule_upgrade` / `cancel_upgrade`), deterministic coordinated halt & seamless resume (`GET /upgrade/plan`, `0aid upgrade plan`, `0aid tx upgrade-propose` / `upgrade-cancel`), Explorer Upgrade Plan panel, Python SDK `upgrade_plan()`, and deterministic `checkpoint_test.go` signature mutation fix |
