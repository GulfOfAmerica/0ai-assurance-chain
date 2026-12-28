# 0AI Assurance Mainnet (`0ai-mainnet-1`)

Public genesis and signed genesis audit artifacts for **`0ai-mainnet-1`**, launched on **`0aid v2.1.0`** (`9de363ec3c85`).

- **Chain ID:** `0ai-mainnet-1`
- **Genesis Time:** `2026-12-28T02:46:30Z`
- **Genesis Hash:** `8d1a95d9703a67f7b9f9ac9508088ebd461935538d0134dd8ff4f5d2e7ab2a92`
- **Initial State Root:** `8348d7a321ea9c8493c79dafe0447bdbd06781425791d315ab20c0a3c7058a33`
- **Validators:** 7 (`val-1`..`val-7`), `70` total voting power, `47` BFT quorum
- **Base Denom:** `u0aig` (`0AIG`)
- **Genesis Auditor (`val-1`):** `0ai11558d63a3c55f62f8ef77653a643b736f635c2d8`
- **Genesis Audit Bundle Hash:** `37ce9446d07736860a187a353a1487f020e46d1ca1259528fe333e13acf0bb3f`

## Offline Verification

```bash
cd networks/mainnet
sha256sum -c SHA256SUMS.txt
0aid genesis validate --file genesis.json
0aid audit verify --file audit-bundle-genesis.json \
  --expected-auditor 0ai11558d63a3c55f62f8ef77653a643b736f635c2d8
```

## Join `0ai-mainnet-1`

Initialize a new mainnet node with an AES-256-GCM sealed key (zero plaintext `node_key.json` on disk) and start it from the generated `v2.0` `validator.json`:

```bash
export MAINNET_SEAL_PASS="<your-strong-passphrase>"

0aid node join \
  --genesis networks/mainnet/genesis.json \
  --home ~/.0ai-mainnet \
  --profile mainnet \
  --peers http://<peer-host>:36656 \
  --seal-passphrase-env MAINNET_SEAL_PASS

0aid node start \
  --config ~/.0ai-mainnet/validator.json \
  --passphrase-env MAINNET_SEAL_PASS
```
