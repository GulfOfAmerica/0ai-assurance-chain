# 0AI Assurance Chain

[![CI](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/ci.yml/badge.svg)](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/ci.yml)
[![Release](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/release.yml/badge.svg)](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/release.yml)
[![Coverage](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/coverage.yml/badge.svg)](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/coverage.yml)
[![Lint and Python matrix](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/lint-and-matrix.yml/badge.svg)](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/lint-and-matrix.yml)
[![External Audit](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/audit.yml/badge.svg)](https://github.com/GulfOfAmerica/0ai-assurance-chain/actions/workflows/audit.yml)
[![Latest Release](https://img.shields.io/github/v/release/GulfOfAmerica/0ai-assurance-chain)](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/latest)
[![Go dependencies](https://img.shields.io/badge/Go%20dependencies-0%20(stdlib%20only)-brightgreen)](go.mod)
[![License](https://img.shields.io/badge/license-Proprietary-blue)](LICENSE)

**Pure-Go, standard-library-only BFT Layer-1 appchain for AI assurance, Coordinated Vulnerability Disclosure (CVD), compliance policy gating, and verifiable external audits.**

`0aid` runs a permissioned BFT validator network with Ed25519 signatures, Merkle inclusion proofs, BFT-signed checkpoints, and an embedded web explorer. Every release is a single static binary with **zero third-party Go dependencies**, and every audit artifact can be verified offline without trusting the node that produced it.

- **AI assurance registry:** governed service registration and release lifecycle, bonded auditor attestations with appeal windows.
- **Coordinated vulnerability disclosure:** authorized research scopes and disclosure findings, with critical-CVD release gating.
- **Compliance policy gating:** deterministic on-chain policies (`policy_set`) evaluated per service (`GET /policies/evaluate`).
- **Verifiable external audits:** BFT-anchored, optionally Ed25519 auditor-signed `ExternalAuditBundle` files (`GET /audit/bundle`, `0aid audit verify`).
- **Zero-plaintext-key operations:** deterministic key derivation and AES-256-GCM sealed validator keys, unsealed only in memory.

Current release: [`v3.0.0`](https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v3.0.0). See [CHANGELOG.md](CHANGELOG.md) and [ROADMAP.md](ROADMAP.md).

## Live Network: `0ai-mainnet-1`

The public genesis and signed genesis audit bundle for the 7-validator `0ai-mainnet-1` network are published in [`networks/mainnet/`](networks/mainnet).

| Field | Value |
| --- | --- |
| Chain ID | `0ai-mainnet-1` |
| Genesis time | `2026-12-28T02:46:30Z` |
| Genesis hash | `8d1a95d9703a67f7b9f9ac9508088ebd461935538d0134dd8ff4f5d2e7ab2a92` |
| Initial state root | `8348d7a321ea9c8493c79dafe0447bdbd06781425791d315ab20c0a3c7058a33` |
| Validators | 7 (`val-1`..`val-7`), 70 total voting power, 47 BFT quorum |
| Genesis auditor (`val-1`) | `0ai11558d63a3c55f62f8ef77653a643b736f635c2d8` |

Verify the published artifacts offline:

```bash
cd networks/mainnet
sha256sum -c SHA256SUMS.txt
0aid genesis validate --file genesis.json
0aid audit verify --file audit-bundle-genesis.json \
  --expected-auditor 0ai11558d63a3c55f62f8ef77653a643b736f635c2d8
```

Join with one command, using an AES-256-GCM sealed key (no plaintext `node_key.json` on disk):

```bash
export MAINNET_SEAL_PASS="<your-strong-passphrase>"

0aid node join \
  --genesis networks/mainnet/genesis.json \
  --home ~/.0ai-mainnet \
  --profile mainnet \
  --peers http://<peer-host>:36656 \
  --sync-from http://<peer-host>:36657 \
  --seal-passphrase-env MAINNET_SEAL_PASS

0aid node start \
  --config ~/.0ai-mainnet/validator.json \
  --passphrase-env MAINNET_SEAL_PASS
```

Inspect discovered P2P peers or fetch the latest signed state snapshot from any live node:

```bash
0aid p2p peers --rpc http://127.0.0.1:36657
0aid fees --rpc http://127.0.0.1:36657
0aid tx receipt <tx-hash> --rpc http://127.0.0.1:36657
curl -s http://127.0.0.1:36657/fees
0aid upgrade plan --rpc http://127.0.0.1:36657
curl -s http://127.0.0.1:36657/upgrade/plan
curl -s http://127.0.0.1:36657/txs/<tx-hash>/receipt
curl -s http://127.0.0.1:36657/p2p/peers
curl -s http://127.0.0.1:36657/snapshot/latest
0aid light-client proof --rpc http://127.0.0.1:36657 --out proof.json
0aid light-client verify proof.json
0aid federation chains --rpc http://127.0.0.1:36657
0aid federation proofs --rpc http://127.0.0.1:36657
```

Transactions support optional priority fees via `--priority-fee <u0aig>` on `0aid tx` and `0aid security` (20% burned, 80% proposer tip, deterministic priority-fee mempool ordering).

See [`networks/mainnet/README.md`](networks/mainnet/README.md) for checksums and details.

## 9 Formal Chain Modules

Inspect them live with `GET /modules`, `GET /modules/invariants`, or `0aid modules list|invariants`.

| Module | Purpose | Transaction types | RPC / CLI |
| --- | --- | --- | --- |
| `bank` | Native balances, nonces, reputation, treasury transfers | `transfer` | `GET /account`, `0aid tx transfer` |
| `staking` | Validator set, delegations, unbonding queue, fee rewards | `validator_update`, `delegate`, `undelegate`, `claim_rewards` | `GET /validators`, `GET /staking/delegations`, `GET /staking/unbonding`, `GET /staking/rewards`, `0aid staking delegations\|unbonding\|rewards` |
| `governance` | Bicameral proposals, voting, tallying, execution, signer rotations | `gov_propose`, `gov_vote`, `gov_tally`, `gov_execute` | `GET /gov/proposals`, `GET /gov/signers`, `0aid tx gov-propose\|gov-vote\|gov-tally\|gov-execute` |
| `registry` | Governed AI service registry and assurance-gated releases | `register_service`, `propose_release`, `activate_release`, `retire_service` | `GET /registry/services`, `GET /registry/releases`, `GET /registry/summary`, `0aid registry list\|show` |
| `attestation` | Bonded auditor attestations, appeals, finalization | `attestation_submit`, `appeal_attestation`, `finalize_attestation`, `resolve_appeal` | `GET /attestations`, `0aid attestation list\|verify` |
| `security` | Authorized research scopes and coordinated disclosure findings | `register_scope`, `submit_finding`, `update_finding_status` | `GET /security/scopes`, `GET /security/findings`, `GET /security/posture`, `0aid security scope-register\|finding-submit\|finding-update` |
| `multisig` | M-of-N threshold vaults and atomic spend execution | `multisig_create`, `multisig_propose`, `multisig_approve` | `GET /multisig/accounts`, `GET /multisig/proposals`, `0aid tx multisig-create\|multisig-propose\|multisig-approve` |
| `policy` | Deterministic compliance policies and service evaluation | `policy_set` | `GET /policies`, `GET /policies/evaluate`, `0aid policy list\|evaluate` |
| `slashing` | Equivocation evidence, validator slashing, unjailing | `submit_evidence`, `unjail_validator` | `GET /slashing/evidence`, `POST /tx` |

## Zero-Plaintext-Key Operations

Validator keys can be derived deterministically (`0aid keys derive`), sealed with PBKDF2-HMAC-SHA256 + AES-256-GCM (`0aid keys seal`), and used without ever writing a plaintext key to disk. Passphrases are read only from an environment variable or a file.

```bash
# 1. Initialize a network with sealed validator keys
export MAINNET_SEED="<master-seed>"
export MAINNET_SEAL_PASS="<your-strong-passphrase>"

0aid genesis init \
  --chain-id 0ai-mainnet-1 \
  --validators 7 \
  --profile mainnet \
  --seed-env MAINNET_SEED \
  --seal-passphrase-env MAINNET_SEAL_PASS \
  --out-dir ./mainnet

# 2. Start a validator from its config; the sealed key is unsealed in memory
0aid node start \
  --config ./mainnet/val-1/validator.json \
  --passphrase-env MAINNET_SEAL_PASS

# 3. Sign transactions with a sealed key
0aid tx transfer \
  --sealed-key ./mainnet/val-1/node_key.sealed.json \
  --passphrase-env MAINNET_SEAL_PASS \
  --to <0ai1...> --amount 1000

# 4. Export and offline-verify an auditor-signed audit bundle
0aid audit bundle \
  --rpc http://127.0.0.1:36657 \
  --sign-sealed-key ./mainnet/val-1/node_key.sealed.json \
  --passphrase-env MAINNET_SEAL_PASS \
  --out audit-bundle.json

0aid audit verify --file audit-bundle.json --expected-auditor <0ai1...>
```

All `0aid tx` subcommands and the `0aid security` transaction subcommands accept `--sealed-key` with `--passphrase-env` or `--passphrase-file`.

## Performance & Verification

- **282** Go tests pass under `go test -race ./...`; **236** Python tests pass.
- **Zero third-party Go dependencies** (`go.mod` declares only the standard library); the Python package declares `dependencies = []`.
- `0aid bench --txs 500 --block-size 50` measured **908.6 TPS** with a **19.8 ms** `VerifyChain` replay on an AMD Ryzen 7 9800X3D.
- Five GitHub Actions workflows gate every change: `CI`, `Release`, `Coverage`, `Lint and Python matrix`, and `External Audit`.

```bash
go build ./cmd/0aid
go test -race ./...
PYTHONPATH=src python3 -m unittest discover -s tests
./0aid bench --txs 500 --block-size 50
```

## Roadmap

Planned enhancements for `v2.6.0` through `v3.0.0` (validator key rotation, external HSM/KMS signers, sentry nodes, and cross-chain assurance proofs) are in [ROADMAP.md](ROADMAP.md).

## Repository Layout

```text
cmd/0aid/            0aid node, CLI, and tooling binary
internal/chain/      BFT consensus, state machine, modules, RPC, explorer, audit pipeline
internal/project/    Pre-launch planning, governance inference, and signer tooling
src/assurancectl/    Python operator CLI and SDK helpers
config/              Topology, genesis, governance, identity, and policy templates
networks/mainnet/    Public 0ai-mainnet-1 genesis and signed genesis audit bundle
docs/                Design, operations, threat model, and launch-control docs
scripts/, tests/     Python validation scripts and test suite
.github/workflows/   CI, Release, Coverage, Lint and Python matrix, External Audit
```

The earlier pre-launch operator tooling is still available through the `Makefile` (`make validate`, `make render-localnet`, `make readiness`, the `governance-*` and `signer-rotation-*` targets, `make module-plan`, `make identity-plan`). The launch control center pack is documented in [`docs/launch-control/README.md`](docs/launch-control/README.md).

## Ownership And Scope

- Owner: `Johnny Watters` (`0ai-Cyberviser`)
- Company: `0AI`

The code, docs, branding, and launch design in this repository are controlled by `Johnny Watters`. This repository does not itself create a live cryptoasset, grant protocol equity, or authorize a public token sale.

License: [0AI Assurance Network Proprietary License](LICENSE). Security reports: [SECURITY.md](SECURITY.md). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
