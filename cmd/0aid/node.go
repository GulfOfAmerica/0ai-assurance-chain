package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func runKeys(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid keys <new|show|derive|seal|unseal> [flags]")
	}
	switch args[0] {
	case "new":
		fs := flag.NewFlagSet("keys new", flag.ContinueOnError)
		name := fs.String("name", "operator", "key label")
		out := fs.String("out", "", "path to save key json (0600)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		kp, err := chain.GenerateKeyPair(*name)
		if err != nil {
			return err
		}
		if strings.TrimSpace(*out) != "" {
			clean := filepath.Clean(*out)
			if err := chain.SaveKeyFile(clean, kp); err != nil {
				return err
			}
			return printJSON(map[string]any{
				"name":       kp.Name,
				"address":    kp.Address,
				"public_key": kp.PubKeyHex(),
				"key_file":   clean,
			})
		}
		return printJSON(kp.ToKeyFile())

	case "show":
		fs := flag.NewFlagSet("keys show", flag.ContinueOnError)
		keyPath := fs.String("key", "", "path to key json file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*keyPath) == "" {
			return errors.New("keys show requires --key")
		}
		kp, err := chain.LoadKeyFile(*keyPath)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{
			"name":       kp.Name,
			"address":    kp.Address,
			"public_key": kp.PubKeyHex(),
		})

	case "derive":
		return runKeysDerive(args[1:])
	case "seal":
		return runKeysSeal(args[1:])
	case "unseal":
		return runKeysUnseal(args[1:])
	default:
		return errors.New("usage: 0aid keys <new|show|derive|seal|unseal> [flags]")
	}
}

func runNode(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid node <init|join|start|status|verify|snapshot|sync-snapshot> [flags]")
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("node init", flag.ContinueOnError)
		home := fs.String("home", "", "chain data directory")
		root := fs.String("root", "", "optional repository root containing config/genesis and config/network-topology.json")
		chainID := fs.String("chain-id", "", "override chain ID")
		moniker := fs.String("moniker", "validator-1", "validator moniker")
		initialBalance := fs.Uint64("initial-balance", chain.DefaultInitialBalance, "initial proposer balance in base denom")
		keyPath := fs.String("key", "", "optional existing Ed25519 key file for proposer")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*home) == "" {
			return errors.New("node init requires --home")
		}
		var kp chain.KeyPair
		var err error
		if strings.TrimSpace(*keyPath) != "" {
			kp, err = chain.LoadKeyFile(*keyPath)
		} else {
			kp, err = chain.GenerateKeyPair(*moniker)
		}
		if err != nil {
			return err
		}
		genesis, err := chain.BuildGenesisFromProject(*root, kp, *moniker, *chainID, *initialBalance)
		if err != nil {
			return err
		}
		st, _, genBlock, err := chain.InitStore(*home, genesis, kp)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{
			"initialized":     true,
			"home":            st.Home,
			"chain_id":        genesis.ChainID,
			"base_denom":      genesis.BaseDenom,
			"proposer":        kp.Address,
			"node_key_path":   st.NodeKeyPath(),
			"genesis_path":    st.GenesisPath(),
			"genesis_hash":    genBlock.Hash,
			"state_root":      genBlock.Header.StateRoot,
			"initial_balance": *initialBalance,
		})

	case "join":
		return runNodeJoin(args[1:])

	case "start":
		resolved, err := resolveNodeStartOptions(args[1:])
		if err != nil {
			return err
		}
		node, err := openNodeForStart(resolved)
		if err != nil {
			return err
		}
		if err := configureNodeWebhooks(node, resolved.WebhooksConfig, resolved.WebhookURL, resolved.WebhookSecret, resolved.WebhookEvents); err != nil {
			node.CloseWebhooks()
			return err
		}
		defer node.CloseWebhooks()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		resolved.Serve.OnListen = func(rAddr net.Addr, pAddr net.Addr) {
			st, _ := node.Status()
			p2pInfo := "shared"
			if pAddr != nil {
				p2pInfo = "http://" + pAddr.String()
			}
			fmt.Fprintf(os.Stderr, "0aid node started: chain_id=%s height=%d rpc=http://%s p2p=%s proposer=%s quorum=%d/%d\n",
				st.ChainID, st.Height, rAddr.String(), p2pInfo, st.Proposer, st.QuorumVotingPower, st.TotalVotingPower)
		}
		return node.ServeWithOptions(ctx, resolved.Serve)

	case "status":
		fs := flag.NewFlagSet("node status", flag.ContinueOnError)
		home := fs.String("home", "", "chain data directory (offline status)")
		rpc := fs.String("rpc", "", "live node RPC base URL (e.g. http://127.0.0.1:26657)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*rpc) != "" {
			var status chain.NodeStatus
			if err := rpcGetJSON(*rpc, "/status", &status); err != nil {
				return err
			}
			return printJSON(status)
		}
		if strings.TrimSpace(*home) == "" {
			return errors.New("node status requires --home or --rpc")
		}
		node, err := chain.OpenNode(*home)
		if err != nil {
			return err
		}
		status, err := node.Status()
		if err != nil {
			return err
		}
		return printJSON(status)

	case "verify":
		fs := flag.NewFlagSet("node verify", flag.ContinueOnError)
		home := fs.String("home", "", "chain data directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*home) == "" {
			return errors.New("node verify requires --home")
		}
		report, err := chain.VerifyChain(*home)
		if err != nil {
			return err
		}
		return printJSON(report)

	case "snapshot":
		return runNodeSnapshot(args[1:])

	case "sync-snapshot":
		fs := flag.NewFlagSet("node sync-snapshot", flag.ContinueOnError)
		rpc := fs.String("rpc", "", "live peer RPC base URL (e.g. http://127.0.0.1:26657)")
		home := fs.String("home", "", "new local node data directory to bootstrap")
		heightFlag := fs.Int64("height", -1, "optional specific snapshot height (-1 for latest)")
		keyPath := fs.String("key", "", "optional existing Ed25519 key file for this node")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*rpc) == "" || strings.TrimSpace(*home) == "" {
			return errors.New("node sync-snapshot requires --rpc and --home")
		}
		var genesis chain.GenesisConfig
		if err := rpcGetJSON(*rpc, "/genesis", &genesis); err != nil {
			return fmt.Errorf("fetch genesis from %s: %w", *rpc, err)
		}
		snapPath := "/snapshot"
		if *heightFlag >= 0 {
			snapPath = fmt.Sprintf("/snapshot?height=%d", *heightFlag)
		}
		var snap chain.StateSnapshot
		if err := rpcGetJSON(*rpc, snapPath, &snap); err != nil {
			return fmt.Errorf("fetch snapshot from %s: %w", *rpc, err)
		}
		if err := chain.VerifySnapshot(snap, genesis.ChainID, snap.GenesisHash); err != nil {
			return fmt.Errorf("snapshot cryptographic verification failed: %w", err)
		}
		var kp chain.KeyPair
		var err error
		if strings.TrimSpace(*keyPath) != "" {
			kp, err = chain.LoadKeyFile(*keyPath)
		} else {
			kp, err = chain.GenerateKeyPair("state-synced-node")
		}
		if err != nil {
			return err
		}
		st, err := chain.RestoreSnapshot(*home, genesis, snap, kp)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{
			"synced":        true,
			"home":          st.Home,
			"chain_id":      snap.ChainID,
			"height":        snap.Height,
			"block_hash":    snap.BlockHash,
			"state_root":    snap.StateRoot,
			"snapshot_hash": snap.SnapshotHash,
			"node_address":  kp.Address,
		})

	default:
		return errors.New("usage: 0aid node <init|join|start|status|verify|snapshot|sync-snapshot> [flags]")
	}
}

func runTx(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid tx <receipt|rotate-validator-key|transfer|validator-update|gov-propose|gov-vote|gov-tally|gov-execute|upgrade-propose|upgrade-cancel|attest|appeal-attestation|finalize-attestation|resolve-appeal|register-service|propose-release|activate-release|retire-service|multisig-create|multisig-propose|multisig-approve|delegate|undelegate|claim-rewards|policy-set|federation-register|federation-submit-proof> [flags]")
	}
	sub := args[0]
	if sub == "receipt" {
		return runTxReceipt(args[1:])
	}
	if sub == "rotate-validator-key" {
		return runTxRotateValidatorKey(args[1:])
	}
	fs := flag.NewFlagSet("tx "+sub, flag.ContinueOnError)
	keyPath := fs.String("key", "", "sender Ed25519 key file path")
	sealedKeyPath := fs.String("sealed-key", "", "sender AES-256-GCM sealed Ed25519 key file path (unsealed in memory)")
	passEnv := fs.String("passphrase-env", "", "environment variable holding --sealed-key decryption passphrase")
	passFile := fs.String("passphrase-file", "", "file path holding --sealed-key decryption passphrase")
	sealPassFile := fs.String("seal-passphrase-file", "", "alias for --passphrase-file")
	chainID := fs.String("chain-id", "", "chain ID (auto-detected when --rpc is set)")
	nonceFlag := fs.Int64("nonce", -1, "sender account nonce (-1 auto-fetches from --rpc)")
	fee := fs.Uint64("fee", 0, "transaction fee in base denom")
	priorityFee := fs.Uint64("priority-fee", 0, "optional priority fee tip/burn in base denom")
	rpc := fs.String("rpc", "", "node RPC base URL to submit tx")
	commit := fs.Bool("commit", false, "request immediate block commit on RPC submit")
	out := fs.String("out", "", "optional path to write signed tx json")

	var (
		to                  *string
		amount              *uint64
		memo                *string
		valID               *string
		moniker             *string
		pubKey              *string
		votingPower         *uint64
		selfBond            *uint64
		active              *bool
		title               *string
		description         *string
		category            *string
		house               *string
		deposit             *uint64
		proposalID          *uint64
		option              *string
		attestationID       *string
		serviceID           *string
		releaseVersion      *string
		artifactDigest      *string
		verdict             *string
		notes               *string
		bond                *uint64
		actionType          *string
		paramProposalBond   *uint64
		paramMinSelfBond    *uint64
		paramMinAuditorBond *uint64
		paramAppealWindow   *uint64
		recipient           *string
		reason              *string
		signersCSV          *string
		policyDigest        *string
		receiptID           *string
		svcName             *string
		repoURL             *string
		metadataDigest      *string
		version             *string
		uphold              *bool

		msID            *string
		msOwners        *string
		msThreshold     *uint64
		msProposalID    *string
		stakingVal      *string
		policyName      *string
		policyService   *string
		policyAttest    *bool
		policyCrit      *bool
		policyHigh      *bool
		policyMaxOpen   *uint64
		policyEnabled   *bool
		upgradeName     *string
		targetVersion   *string
		upgradeHeight   *uint64
		upgradeInfo     *string
		upgradeChecksum *string
		fedPeerChainID  *string
		fedPeerDesc     *string
		fedPeerRPC      *string
		fedValsFile     *string
		fedMinQuorumBps *uint64
		fedProofFile    *string
	)

	switch sub {
	case "transfer":
		to = fs.String("to", "", "recipient 0ai1 address")
		amount = fs.Uint64("amount", 0, "amount in base denom")
		memo = fs.String("memo", "", "optional memo")
	case "validator-update":
		valID = fs.String("id", "", "validator ID")
		moniker = fs.String("moniker", "", "validator moniker")
		pubKey = fs.String("pub-key", "", "validator Ed25519 public key hex (defaults to sender pubkey)")
		votingPower = fs.Uint64("voting-power", 10, "validator voting power")
		selfBond = fs.Uint64("self-bond", chain.DefaultMinSelfBond, "validator self-bond in base denom")
		active = fs.Bool("active", true, "validator active status")
	case "gov-propose":
		title = fs.String("title", "", "proposal title")
		description = fs.String("description", "", "proposal description")
		category = fs.String("category", "general", "proposal category")
		house = fs.String("house", chain.HouseTokenHouse, "governance house (token_house|safety_council)")
		deposit = fs.Uint64("deposit", chain.DefaultProposalBond, "proposal deposit in base denom")
		actionType = fs.String("action", "", "optional executable action (param_update|treasury_spend|emergency_pause|emergency_unpause|signer_rotation)")
		paramProposalBond = fs.Uint64("param-proposal-bond", 0, "param_update: new proposal_bond")
		paramMinSelfBond = fs.Uint64("param-min-self-bond", 0, "param_update: new min_self_bond")
		paramMinAuditorBond = fs.Uint64("param-min-auditor-bond", 0, "param_update: new min_auditor_bond")
		paramAppealWindow = fs.Uint64("param-appeal-window", 0, "param_update: new appeal_window_blocks")
		recipient = fs.String("recipient", "", "treasury_spend: recipient 0ai1 address")
		amount = fs.Uint64("amount", 0, "treasury_spend: disbursement amount in base denom")
		reason = fs.String("reason", "", "treasury_spend: disbursement reason")
		signersCSV = fs.String("signers", "", "signer_rotation: comma-separated signer IDs")
		policyDigest = fs.String("policy-digest", "", "signer_rotation: checkpoint signer policy digest")
		receiptID = fs.String("receipt-id", "", "signer_rotation: rotation receipt ID")
		upgradeName = fs.String("upgrade-name", "", "schedule_upgrade: upgrade plan name")
		targetVersion = fs.String("target-version", "", "schedule_upgrade: target binary version (e.g. v2.6.0)")
		upgradeHeight = fs.Uint64("upgrade-height", 0, "schedule_upgrade: coordinated halt height")
		upgradeInfo = fs.String("upgrade-info", "", "schedule_upgrade: optional release notes or URL")
		upgradeChecksum = fs.String("upgrade-checksum", "", "schedule_upgrade: optional SHA256 hex digest")
	case "upgrade-propose":
		title = fs.String("title", "", "proposal title (defaults to upgrade name)")
		description = fs.String("description", "", "proposal description")
		house = fs.String("house", chain.HouseTokenHouse, "governance house (token_house|safety_council)")
		deposit = fs.Uint64("deposit", chain.DefaultProposalBond, "proposal deposit in base denom")
		upgradeName = fs.String("name", "", "upgrade plan name (e.g. v2.6.0-hsm-sentry)")
		targetVersion = fs.String("target-version", "", "target binary version (e.g. v2.6.0)")
		upgradeHeight = fs.Uint64("height", 0, "coordinated halt height (must be > current height)")
		upgradeInfo = fs.String("info", "", "optional release notes or URL")
		upgradeChecksum = fs.String("checksum", "", "optional SHA256 hex digest")
	case "upgrade-cancel":
		title = fs.String("title", "Cancel scheduled upgrade", "proposal title")
		description = fs.String("description", "", "proposal description / reason")
		house = fs.String("house", chain.HouseTokenHouse, "governance house (token_house|safety_council)")
		deposit = fs.Uint64("deposit", chain.DefaultProposalBond, "proposal deposit in base denom")
	case "gov-vote":
		proposalID = fs.Uint64("proposal-id", 0, "proposal ID")
		option = fs.String("option", "", "vote option (yes|no|abstain|veto)")
		house = fs.String("house", "", "governance house (optional)")
	case "gov-tally":
		proposalID = fs.Uint64("proposal-id", 0, "proposal ID")
	case "gov-execute":
		proposalID = fs.Uint64("proposal-id", 0, "passed proposal ID to execute on-chain")
	case "register-service":
		serviceID = fs.String("id", "", "unique governed service ID")
		svcName = fs.String("name", "", "human-readable service name")
		repoURL = fs.String("repo-url", "", "optional repository URL")
		metadataDigest = fs.String("metadata-digest", "", "optional safety metadata digest")
	case "propose-release":
		serviceID = fs.String("service", "", "governed service ID")
		version = fs.String("version", "", "release version")
		artifactDigest = fs.String("digest", "", "release artifact digest")
	case "activate-release":
		serviceID = fs.String("service", "", "governed service ID")
		version = fs.String("version", "", "release version")
	case "retire-service":
		serviceID = fs.String("id", "", "governed service ID")
		reason = fs.String("reason", "", "retirement reason")
	case "appeal-attestation":
		attestationID = fs.String("id", "", "attestation ID to appeal")
		reason = fs.String("reason", "", "appeal reason")
		bond = fs.Uint64("bond", chain.DefaultMinAuditorBond, "appeal bond in base denom")
	case "finalize-attestation":
		attestationID = fs.String("id", "", "attestation ID to finalize")
	case "resolve-appeal":
		attestationID = fs.String("id", "", "appealed attestation ID")
		uphold = fs.Bool("uphold", false, "true to uphold appeal (revoke attestation), false to reject appeal (finalize)")
		notes = fs.String("notes", "", "resolution notes")
	case "multisig-create":
		msID = fs.String("id", "", "unique multisig vault ID")
		title = fs.String("title", "", "optional vault title")
		msOwners = fs.String("owners", "", "comma-separated owner 0ai1 addresses")
		msThreshold = fs.Uint64("threshold", 1, "approval threshold M (1 <= M <= owners)")
		deposit = fs.Uint64("deposit", 0, "optional initial vault deposit in base denom")
	case "multisig-propose":
		msProposalID = fs.String("proposal-id", "", "unique multisig proposal ID")
		msID = fs.String("multisig-id", "", "multisig vault ID")
		to = fs.String("to", "", "recipient 0ai1 address")
		amount = fs.Uint64("amount", 0, "amount in base denom")
		memo = fs.String("memo", "", "optional memo")
	case "multisig-approve":
		msProposalID = fs.String("proposal-id", "", "pending multisig proposal ID")
	case "delegate":
		stakingVal = fs.String("validator", "", "validator ID or operator address")
		amount = fs.Uint64("amount", 0, "amount to delegate in base denom")
	case "undelegate":
		stakingVal = fs.String("validator", "", "validator ID or operator address")
		amount = fs.Uint64("amount", 0, "amount to undelegate in base denom")
	case "claim-rewards":
	case "policy-set":
		msID = fs.String("id", "", "policy ID")
		policyName = fs.String("name", "", "policy name")
		policyService = fs.String("service-id", "", "service ID or * for all services")
		policyAttest = fs.Bool("require-passed-attestation", false, "require a finalized passing attestation")
		policyCrit = fs.Bool("block-on-critical", false, "non-compliant while an open critical CVD finding exists")
		policyHigh = fs.Bool("block-on-high", false, "non-compliant while an open high CVD finding exists")
		policyMaxOpen = fs.Uint64("max-open-findings", 0, "maximum open findings (0 = unlimited)")
		policyEnabled = fs.Bool("enabled", true, "whether the policy is enabled (true|false)")
	case "federation-register":
		fedPeerChainID = fs.String("peer-chain-id", "", "trusted peer 0AI chain ID")
		fedPeerDesc = fs.String("description", "", "peer chain description")
		fedPeerRPC = fs.String("peer-rpc", "", "optional peer chain RPC URL")
		fedValsFile = fs.String("validators-file", "", "JSON file with peer validator set (array, /validators response, or proof bundle)")
		fedMinQuorumBps = fs.Uint64("min-quorum-bps", 0, "optional minimum quorum in basis points (6667..10000)")
	case "federation-submit-proof":
		fedProofFile = fs.String("proof-file", "", "JSON file containing exported LightClientAssuranceProof")
	case "attest":
		attestationID = fs.String("id", "", "unique attestation ID")
		serviceID = fs.String("service", "", "governed service ID")
		releaseVersion = fs.String("release", "", "release version")
		artifactDigest = fs.String("digest", "", "artifact digest (e.g. sha256:...)")
		verdict = fs.String("verdict", chain.VerdictPass, "attestation verdict (pass|fail|conditional)")
		notes = fs.String("notes", "", "optional auditor notes")
		bond = fs.Uint64("bond", chain.DefaultMinAuditorBond, "auditor bond in base denom")
	default:
		return errors.New("usage: 0aid tx <transfer|validator-update|gov-propose|gov-vote|gov-tally|gov-execute|attest|appeal-attestation|finalize-attestation|resolve-appeal|register-service|propose-release|activate-release|retire-service|multisig-create|multisig-propose|multisig-approve|delegate|undelegate|claim-rewards|policy-set|federation-register|federation-submit-proof> [flags]")
	}

	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	resolvedPassFile := strings.TrimSpace(*passFile)
	if resolvedPassFile == "" {
		resolvedPassFile = strings.TrimSpace(*sealPassFile)
	}
	kp, err := loadSigningKeyPair(*keyPath, *sealedKeyPath, *passEnv, resolvedPassFile)
	if err != nil {
		return fmt.Errorf("tx %s: %w", sub, err)
	}

	resolvedChainID := strings.TrimSpace(*chainID)
	var resolvedNonce uint64
	if *nonceFlag >= 0 {
		resolvedNonce = uint64(*nonceFlag)
	} else if strings.TrimSpace(*rpc) != "" {
		var acc chain.Account
		if err := rpcGetJSON(*rpc, "/account?address="+url.QueryEscape(kp.Address), &acc); err != nil {
			return fmt.Errorf("fetch sender nonce from rpc: %w", err)
		}
		resolvedNonce = acc.Nonce
	}
	if resolvedChainID == "" {
		if strings.TrimSpace(*rpc) != "" {
			var st chain.NodeStatus
			if err := rpcGetJSON(*rpc, "/status", &st); err != nil {
				return fmt.Errorf("fetch chain_id from rpc: %w", err)
			}
			resolvedChainID = st.ChainID
		} else {
			resolvedChainID = chain.DefaultChainID
		}
	}

	var txType string
	var payload any
	switch sub {
	case "transfer":
		txType = chain.TxTypeTransfer
		payload = chain.TransferPayload{To: *to, Amount: *amount, Memo: *memo}
	case "validator-update":
		txType = chain.TxTypeValidatorUpdate
		payload = chain.ValidatorUpdatePayload{
			ValidatorID: *valID,
			Moniker:     *moniker,
			PubKey:      *pubKey,
			VotingPower: *votingPower,
			SelfBond:    *selfBond,
			Active:      *active,
		}
	case "gov-propose":
		txType = chain.TxTypeGovPropose
		var action *chain.GovernanceAction
		if act := strings.TrimSpace(*actionType); act != "" {
			action = &chain.GovernanceAction{
				Type:            act,
				Recipient:       *recipient,
				Amount:          *amount,
				Reason:          *reason,
				Signers:         splitCSV(*signersCSV),
				PolicyDigest:    *policyDigest,
				ReceiptID:       *receiptID,
				UpgradeName:     *upgradeName,
				TargetVersion:   *targetVersion,
				UpgradeHeight:   *upgradeHeight,
				UpgradeInfo:     *upgradeInfo,
				UpgradeChecksum: *upgradeChecksum,
			}
			if *paramProposalBond > 0 {
				v := *paramProposalBond
				action.ProposalBond = &v
			}
			if *paramMinSelfBond > 0 {
				v := *paramMinSelfBond
				action.MinSelfBond = &v
			}
			if *paramMinAuditorBond > 0 {
				v := *paramMinAuditorBond
				action.MinAuditorBond = &v
			}
			if *paramAppealWindow > 0 {
				v := *paramAppealWindow
				action.AppealWindowBlocks = &v
			}
		}
		payload = chain.GovProposePayload{
			Title:       *title,
			Description: *description,
			Category:    *category,
			House:       *house,
			Deposit:     *deposit,
			Action:      action,
		}
	case "gov-vote":
		txType = chain.TxTypeGovVote
		payload = chain.GovVotePayload{
			ProposalID: *proposalID,
			Option:     *option,
			House:      *house,
		}
	case "gov-tally":
		txType = chain.TxTypeGovTally
		payload = chain.GovTallyPayload{ProposalID: *proposalID}
	case "gov-execute":
		txType = chain.TxTypeGovExecute
		payload = chain.GovExecutePayload{ProposalID: *proposalID}
	case "upgrade-propose":
		txType = chain.TxTypeGovPropose
		propTitle := strings.TrimSpace(*title)
		if propTitle == "" {
			propTitle = "Schedule upgrade " + strings.TrimSpace(*upgradeName)
		}
		payload = chain.GovProposePayload{
			Title:       propTitle,
			Description: *description,
			Category:    "upgrade",
			House:       *house,
			Deposit:     *deposit,
			Action: &chain.GovernanceAction{
				Type:            chain.GovActionScheduleUpgrade,
				UpgradeName:     *upgradeName,
				TargetVersion:   *targetVersion,
				UpgradeHeight:   *upgradeHeight,
				UpgradeInfo:     *upgradeInfo,
				UpgradeChecksum: *upgradeChecksum,
			},
		}
	case "upgrade-cancel":
		txType = chain.TxTypeGovPropose
		payload = chain.GovProposePayload{
			Title:       *title,
			Description: *description,
			Category:    "upgrade",
			House:       *house,
			Deposit:     *deposit,
			Action: &chain.GovernanceAction{
				Type: chain.GovActionCancelUpgrade,
			},
		}
	case "register-service":
		txType = chain.TxTypeRegisterService
		payload = chain.RegisterServicePayload{
			ServiceID:      *serviceID,
			Name:           *svcName,
			RepoURL:        *repoURL,
			MetadataDigest: *metadataDigest,
		}
	case "propose-release":
		txType = chain.TxTypeProposeRelease
		payload = chain.ProposeReleasePayload{
			ServiceID:      *serviceID,
			Version:        *version,
			ArtifactDigest: *artifactDigest,
		}
	case "activate-release":
		txType = chain.TxTypeActivateRelease
		payload = chain.ActivateReleasePayload{
			ServiceID: *serviceID,
			Version:   *version,
		}
	case "retire-service":
		txType = chain.TxTypeRetireService
		payload = chain.RetireServicePayload{
			ServiceID: *serviceID,
			Reason:    *reason,
		}
	case "appeal-attestation":
		txType = chain.TxTypeAppealAttestation
		payload = chain.AppealAttestationPayload{
			AttestationID: *attestationID,
			Reason:        *reason,
			Bond:          *bond,
		}
	case "finalize-attestation":
		txType = chain.TxTypeFinalizeAttestation
		payload = chain.FinalizeAttestationPayload{
			AttestationID: *attestationID,
		}
	case "resolve-appeal":
		txType = chain.TxTypeResolveAppeal
		payload = chain.ResolveAppealPayload{
			AttestationID:   *attestationID,
			Uphold:          *uphold,
			ResolutionNotes: *notes,
		}
	case "multisig-create":
		txType = chain.TxTypeMultisigCreate
		payload = chain.MultisigCreatePayload{
			MultisigID:          *msID,
			Title:               *title,
			Owners:              splitCSV(*msOwners),
			Threshold:           *msThreshold,
			InitialDepositU0AIG: *deposit,
		}
	case "multisig-propose":
		txType = chain.TxTypeMultisigPropose
		payload = chain.MultisigProposePayload{
			ProposalID: *msProposalID,
			MultisigID: *msID,
			Recipient:  *to,
			Amount:     *amount,
			Memo:       *memo,
		}
	case "multisig-approve":
		txType = chain.TxTypeMultisigApprove
		payload = chain.MultisigApprovePayload{ProposalID: *msProposalID}
	case "delegate":
		txType = chain.TxTypeDelegate
		payload = chain.DelegatePayload{Validator: *stakingVal, Amount: *amount}
	case "undelegate":
		txType = chain.TxTypeUndelegate
		payload = chain.UndelegatePayload{Validator: *stakingVal, Amount: *amount}
	case "claim-rewards":
		txType = chain.TxTypeClaimRewards
		payload = chain.ClaimRewardsPayload{}
	case "policy-set":
		txType = chain.TxTypePolicySet
		enabled := *policyEnabled
		payload = chain.PolicySetPayload{
			PolicyID:                 *msID,
			Name:                     *policyName,
			ServiceID:                *policyService,
			RequirePassedAttestation: *policyAttest,
			BlockOnCriticalCVD:       *policyCrit,
			BlockOnHighCVD:           *policyHigh,
			MaxOpenFindings:          *policyMaxOpen,
			Enabled:                  &enabled,
		}
	case "federation-register":
		if strings.TrimSpace(*fedPeerChainID) == "" {
			return errors.New("federation-register requires --peer-chain-id")
		}
		if strings.TrimSpace(*fedValsFile) == "" {
			return errors.New("federation-register requires --validators-file")
		}
		vals, err := loadFederatedValidatorsFile(*fedValsFile)
		if err != nil {
			return err
		}
		txType = chain.TxTypeFederationRegisterChain
		payload = chain.FederationRegisterChainPayload{
			ChainID:      strings.TrimSpace(*fedPeerChainID),
			Description:  strings.TrimSpace(*fedPeerDesc),
			RPCURL:       strings.TrimSpace(*fedPeerRPC),
			Validators:   vals,
			MinQuorumBps: *fedMinQuorumBps,
		}
	case "federation-submit-proof":
		if strings.TrimSpace(*fedProofFile) == "" {
			return errors.New("federation-submit-proof requires --proof-file")
		}
		var proof chain.LightClientAssuranceProof
		if err := readJSONFile(*fedProofFile, &proof); err != nil {
			return err
		}
		txType = chain.TxTypeFederationSubmitProof
		payload = chain.FederationSubmitProofPayload{Proof: proof}
	case "attest":
		txType = chain.TxTypeAttestationSubmit
		payload = chain.AttestationSubmitPayload{
			AttestationID:  *attestationID,
			ServiceID:      *serviceID,
			ReleaseVersion: *releaseVersion,
			ArtifactDigest: *artifactDigest,
			Verdict:        *verdict,
			Notes:          *notes,
			Bond:           *bond,
		}
	}

	tx, err := chain.NewSignedTxWithPriorityFee(resolvedChainID, txType, resolvedNonce, *fee, *priorityFee, payload, kp)
	if err != nil {
		return err
	}

	if strings.TrimSpace(*out) != "" {
		raw, err := json.MarshalIndent(tx, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(filepath.Clean(*out), raw, 0o644); err != nil {
			return err
		}
	}

	if strings.TrimSpace(*rpc) != "" {
		endpoint := "/tx"
		if *commit {
			endpoint = "/tx?commit=true"
		}
		var resp map[string]any
		if err := rpcPostJSON(*rpc, endpoint, tx, &resp); err != nil {
			return err
		}
		return printJSON(resp)
	}
	return printJSON(tx)
}

func rpcHTTPClient() *http.Client {
	return &http.Client{Timeout: 15 * time.Second}
}

func rpcGetJSON(baseURL, path string, dest any) error {
	endpoint := strings.TrimRight(strings.TrimSpace(baseURL), "/") + path
	resp, err := rpcHTTPClient().Get(endpoint)
	if err != nil {
		return fmt.Errorf("rpc GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("read rpc response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("rpc GET %s failed (%d): %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return fmt.Errorf("decode rpc response: %w", err)
	}
	return nil
}

func rpcPostJSON(baseURL, path string, payload any, dest any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(strings.TrimSpace(baseURL), "/") + path
	resp, err := rpcHTTPClient().Post(endpoint, "application/json", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("rpc POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("read rpc response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("rpc POST %s failed (%d): %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return fmt.Errorf("decode rpc response: %w", err)
	}
	return nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func runNodeSnapshot(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid node snapshot <create|verify|restore> [flags]")
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("node snapshot create", flag.ContinueOnError)
		home := fs.String("home", "", "chain data directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*home) == "" {
			return errors.New("node snapshot create requires --home")
		}
		node, err := chain.OpenNode(*home)
		if err != nil {
			return err
		}
		snap, path, err := node.CreateAndSaveSnapshot()
		if err != nil {
			return err
		}
		return printJSON(map[string]any{
			"created":       true,
			"height":        snap.Height,
			"block_hash":    snap.BlockHash,
			"state_root":    snap.StateRoot,
			"snapshot_hash": snap.SnapshotHash,
			"signer":        snap.SignerAddress,
			"path":          path,
		})

	case "verify":
		fs := flag.NewFlagSet("node snapshot verify", flag.ContinueOnError)
		file := fs.String("file", "", "snapshot json file path")
		genesisPath := fs.String("genesis", "", "optional genesis.json path to verify chain_id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*file) == "" {
			return errors.New("node snapshot verify requires --file")
		}
		snap, err := chain.LoadSnapshotFile(*file)
		if err != nil {
			return err
		}
		expectedChainID := ""
		if strings.TrimSpace(*genesisPath) != "" {
			var g chain.GenesisConfig
			if err := readJSONFile(*genesisPath, &g); err != nil {
				return err
			}
			expectedChainID = g.ChainID
		}
		if err := chain.VerifySnapshot(snap, expectedChainID, ""); err != nil {
			return err
		}
		return printJSON(map[string]any{
			"valid":         true,
			"chain_id":      snap.ChainID,
			"height":        snap.Height,
			"block_hash":    snap.BlockHash,
			"state_root":    snap.StateRoot,
			"snapshot_hash": snap.SnapshotHash,
			"signer":        snap.SignerAddress,
		})

	case "restore":
		fs := flag.NewFlagSet("node snapshot restore", flag.ContinueOnError)
		file := fs.String("file", "", "snapshot json file path")
		home := fs.String("home", "", "new local node data directory")
		genesisPath := fs.String("genesis", "", "genesis.json file path")
		keyPath := fs.String("key", "", "optional existing Ed25519 key file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*file) == "" || strings.TrimSpace(*home) == "" || strings.TrimSpace(*genesisPath) == "" {
			return errors.New("node snapshot restore requires --file, --home, and --genesis")
		}
		snap, err := chain.LoadSnapshotFile(*file)
		if err != nil {
			return err
		}
		var g chain.GenesisConfig
		if err := readJSONFile(*genesisPath, &g); err != nil {
			return err
		}
		var kp chain.KeyPair
		if strings.TrimSpace(*keyPath) != "" {
			kp, err = chain.LoadKeyFile(*keyPath)
		} else {
			kp, err = chain.GenerateKeyPair("restored-node")
		}
		if err != nil {
			return err
		}
		st, err := chain.RestoreSnapshot(*home, g, snap, kp)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{
			"restored":      true,
			"home":          st.Home,
			"chain_id":      snap.ChainID,
			"height":        snap.Height,
			"block_hash":    snap.BlockHash,
			"state_root":    snap.StateRoot,
			"snapshot_hash": snap.SnapshotHash,
			"node_address":  kp.Address,
		})

	default:
		return errors.New("usage: 0aid node snapshot <create|verify|restore> [flags]")
	}
}

func runExplorer(args []string) error {
	fs := flag.NewFlagSet("explorer", flag.ContinueOnError)
	rpcURL := fs.String("rpc", "http://127.0.0.1:26657", "target 0aid node RPC URL")
	listenAddr := fs.String("listen", "127.0.0.1:8080", "local HTTP address for the standalone explorer UI")
	if err := fs.Parse(args); err != nil {
		return err
	}

	handler, err := chain.NewExplorerProxyHandler(*rpcURL)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return fmt.Errorf("listen explorer %s: %w", *listenAddr, err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	_ = printJSON(map[string]any{
		"status":       "listening",
		"explorer_url": "http://" + ln.Addr().String() + "/explorer",
		"target_rpc":   strings.TrimRight(strings.TrimSpace(*rpcURL), "/"),
	})

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case serveErr := <-errCh:
		return serveErr
	}
}

type resolvedNodeStart struct {
	Home           string
	ConfigPath     string
	SealedKeyPath  string
	PassphraseEnv  string
	PassphraseFile string
	SignerSocket   string
	WebhooksConfig string
	WebhookURL     string
	WebhookSecret  string
	WebhookEvents  string
	Serve          chain.ServeOptions
}

func resolveNodeStartOptions(args []string) (resolvedNodeStart, error) {
	fs := flag.NewFlagSet("node start", flag.ContinueOnError)
	configPath := fs.String("config", "", "optional v2.0 validator node config JSON file")
	home := fs.String("home", "", "chain data directory")
	rpcAddr := fs.String("rpc-addr", "127.0.0.1:26657", "HTTP JSON-RPC listen address")
	p2pListen := fs.String("p2p-listen", "", "optional dedicated HTTP P2P listen address (defaults to sharing --rpc-addr)")
	metricsListen := fs.String("metrics-listen", "", "optional dedicated Prometheus /metrics listen address (e.g. 127.0.0.1:26660)")
	p2pURL := fs.String("p2p-url", "", "advertised P2P URL (defaults to http://<p2p-listen> or http://<rpc-addr>)")
	peersCSV := fs.String("peers", "", "comma-separated persistent peer P2P URLs")
	seedsCSV := fs.String("seeds", "", "comma-separated seed node P2P URLs")
	privatePeersCSV := fs.String("private-peers", "", "comma-separated private peer P2P URLs (hidden from public /p2p/peers and PEX)")
	role := fs.String("role", chain.NodeRoleValidator, "node operational role: validator, sentry, or full")
	disablePEX := fs.Bool("disable-pex", false, "disable periodic peer exchange (PEX) discovery")
	blockTime := fs.Duration("block-time", 2*time.Second, "block production interval (0 for on-demand only)")
	sealedKey := fs.String("sealed-key", "", "optional AES-256-GCM sealed validator key JSON file (unsealed in memory only)")
	signerSocket := fs.String("signer-socket", "", "optional Unix domain socket path for external HSM/KMS signer daemon")
	passEnv := fs.String("passphrase-env", "", "environment variable holding sealed key decryption passphrase")
	passFile := fs.String("passphrase-file", "", "file path holding sealed key decryption passphrase")
	webhookURL := fs.String("webhook-url", "", "optional webhook alert receiver URL (http:// or https://)")
	webhookSecret := fs.String("webhook-secret", "", "optional HMAC-SHA256 signing secret for --webhook-url")
	webhookEvents := fs.String("webhook-events", "", "comma-separated events for --webhook-url (default: all events)")
	webhooksConfig := fs.String("webhooks-config", "", "optional webhooks JSON config file (defaults to <home>/webhooks.json when present)")
	if err := fs.Parse(args); err != nil {
		return resolvedNodeStart{}, err
	}

	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	out := resolvedNodeStart{
		Home:           strings.TrimSpace(*home),
		ConfigPath:     strings.TrimSpace(*configPath),
		SealedKeyPath:  strings.TrimSpace(*sealedKey),
		PassphraseEnv:  strings.TrimSpace(*passEnv),
		PassphraseFile: strings.TrimSpace(*passFile),
		SignerSocket:   strings.TrimSpace(*signerSocket),
		WebhooksConfig: strings.TrimSpace(*webhooksConfig),
		WebhookURL:     strings.TrimSpace(*webhookURL),
		WebhookSecret:  strings.TrimSpace(*webhookSecret),
		WebhookEvents:  strings.TrimSpace(*webhookEvents),
		Serve: chain.ServeOptions{
			RPCAddr:      strings.TrimSpace(*rpcAddr),
			P2PAddr:      strings.TrimSpace(*p2pListen),
			MetricsAddr:  strings.TrimSpace(*metricsListen),
			P2PURL:       strings.TrimSpace(*p2pURL),
			Peers:        splitCSV(*peersCSV),
			Seeds:        splitCSV(*seedsCSV),
			PrivatePeers: splitCSV(*privatePeersCSV),
			Role:         strings.TrimSpace(*role),
			DisablePEX:   *disablePEX,
			BlockTime:    *blockTime,
		},
	}

	var cfgSealedPath string
	if out.ConfigPath != "" {
		cfg, err := chain.LoadValidatorValidatorNodeConfig(out.ConfigPath)
		if err != nil {
			return resolvedNodeStart{}, fmt.Errorf("load --config: %w", err)
		}
		if !explicit["home"] && strings.TrimSpace(cfg.Home) != "" {
			out.Home = strings.TrimSpace(cfg.Home)
		}
		if !explicit["rpc-addr"] {
			out.Serve.RPCAddr = strings.TrimSpace(cfg.RPCAddr)
		}
		if !explicit["p2p-listen"] {
			out.Serve.P2PAddr = strings.TrimSpace(cfg.P2PListen)
		}
		if !explicit["p2p-url"] {
			out.Serve.P2PURL = strings.TrimSpace(cfg.P2PURL)
		}
		if !explicit["metrics-listen"] {
			out.Serve.MetricsAddr = strings.TrimSpace(cfg.MetricsListen)
		}
		if !explicit["peers"] {
			out.Serve.Peers = append([]string(nil), cfg.Peers...)
		}
		if !explicit["block-time"] {
			dur, err := time.ParseDuration(strings.TrimSpace(cfg.BlockTime))
			if err != nil {
				return resolvedNodeStart{}, fmt.Errorf("parse config block_time: %w", err)
			}
			out.Serve.BlockTime = dur
		}
		if !explicit["private-peers"] && len(cfg.PrivatePeers) > 0 {
			out.Serve.PrivatePeers = append([]string(nil), cfg.PrivatePeers...)
		}
		if !explicit["role"] && strings.TrimSpace(cfg.Role) != "" {
			out.Serve.Role = strings.TrimSpace(cfg.Role)
		}
		if !explicit["disable-pex"] && cfg.DisablePEX {
			out.Serve.DisablePEX = true
		}
		if !explicit["signer-socket"] && strings.TrimSpace(cfg.SignerSocket) != "" {
			out.SignerSocket = strings.TrimSpace(cfg.SignerSocket)
		}
		if !explicit["webhooks-config"] && strings.TrimSpace(cfg.WebhooksConfig) != "" {
			out.WebhooksConfig = strings.TrimSpace(cfg.WebhooksConfig)
		}
		cfgSealedPath = cfg.EffectiveSealedKeyPath()
	}

	if out.Home == "" {
		return resolvedNodeStart{}, errors.New("node start requires --home (or home in --config)")
	}
	normRole, err := chain.NormalizeNodeRole(out.Serve.Role)
	if err != nil {
		return resolvedNodeStart{}, err
	}
	out.Serve.Role = normRole

	if out.SignerSocket == "" && !explicit["sealed-key"] && cfgSealedPath != "" {
		resolvedPath := resolveRelativeKeyPath(cfgSealedPath, out.ConfigPath, out.Home)
		hasPassphrase := out.PassphraseEnv != "" || out.PassphraseFile != ""
		_, plainErr := os.Stat(chain.NewStore(out.Home).NodeKeyPath())
		_, sealedErr := os.Stat(resolvedPath)
		if hasPassphrase || (os.IsNotExist(plainErr) && sealedErr == nil) {
			out.SealedKeyPath = resolvedPath
		}
	}

	return out, nil
}

func resolveRelativeKeyPath(candidate, configPath, home string) string {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" || filepath.IsAbs(trimmed) {
		return trimmed
	}
	if _, err := os.Stat(trimmed); err == nil {
		return filepath.Clean(trimmed)
	}
	if home != "" {
		inHome := filepath.Join(home, trimmed)
		if _, err := os.Stat(inHome); err == nil {
			return filepath.Clean(inHome)
		}
	}
	if configPath != "" {
		inCfgDir := filepath.Join(filepath.Dir(configPath), trimmed)
		if _, err := os.Stat(inCfgDir); err == nil {
			return filepath.Clean(inCfgDir)
		}
	}
	if home != "" {
		return filepath.Clean(filepath.Join(home, trimmed))
	}
	return filepath.Clean(trimmed)
}

func openNodeForStart(resolved resolvedNodeStart) (*chain.Node, error) {
	var node *chain.Node
	var err error
	if strings.TrimSpace(resolved.SignerSocket) != "" {
		signer, serr := chain.NewSocketSigner(resolved.SignerSocket)
		if serr != nil {
			return nil, serr
		}
		node, err = chain.OpenNodeWithSigner(resolved.Home, signer)
	} else if strings.TrimSpace(resolved.SealedKeyPath) != "" {
		passphrase, perr := chain.ReadSecretFromEnvOrFile(resolved.PassphraseEnv, resolved.PassphraseFile, "node start sealed key passphrase")
		if perr != nil {
			return nil, perr
		}
		sf, lerr := chain.LoadSealedKeyFile(resolved.SealedKeyPath)
		if lerr != nil {
			return nil, lerr
		}
		kp, uerr := chain.UnsealKeyPair(sf, passphrase)
		if uerr != nil {
			return nil, uerr
		}
		node, err = chain.OpenNodeWithKey(resolved.Home, &kp)
	} else {
		node, err = chain.OpenNode(resolved.Home)
	}
	if err != nil {
		return nil, err
	}
	if err := node.SetRole(resolved.Serve.Role); err != nil {
		return nil, err
	}
	node.SetPrivatePeers(resolved.Serve.PrivatePeers)
	node.SetDisablePEX(resolved.Serve.DisablePEX)
	return node, nil
}

// loadSigningKeyPair loads an Ed25519 signing key from either a plaintext --key file
// or an AES-256-GCM --sealed-key file (unsealed strictly in memory via --passphrase-env or --passphrase-file).
func loadSigningKeyPair(keyPath, sealedKeyPath, passEnv, passFile string) (chain.KeyPair, error) {
	plain := strings.TrimSpace(keyPath)
	sealed := strings.TrimSpace(sealedKeyPath)
	if plain != "" && sealed != "" {
		return chain.KeyPair{}, errors.New("specify only one of --key or --sealed-key, not both")
	}
	if plain == "" && sealed == "" {
		return chain.KeyPair{}, errors.New("requires --key or --sealed-key")
	}
	if plain != "" {
		return chain.LoadKeyFile(plain)
	}
	passphrase, err := chain.ReadSecretFromEnvOrFile(passEnv, passFile, "tx signing key passphrase")
	if err != nil {
		return chain.KeyPair{}, err
	}
	sf, err := chain.LoadSealedKeyFile(sealed)
	if err != nil {
		return chain.KeyPair{}, err
	}
	return chain.UnsealKeyPair(sf, passphrase)
}

func runNodeJoin(args []string) error {
	fs := flag.NewFlagSet("node join", flag.ContinueOnError)
	genesisPath := fs.String("genesis", "", "path to existing network genesis.json")
	home := fs.String("home", "", "node data directory to initialize")
	peersCSV := fs.String("peers", "", "comma-separated persistent peer P2P URLs")
	syncFrom := fs.String("sync-from", "", "optional RPC URL to fast-sync verified state snapshot from (GET <rpc>/snapshot/latest)")
	profileFlag := fs.String("profile", chain.ProfileMainnet, "validator config profile: dev, testnet, or mainnet")
	moniker := fs.String("moniker", "node-1", "node key label/moniker")
	rpcAddr := fs.String("rpc-addr", "127.0.0.1:26657", "HTTP JSON-RPC listen address")
	p2pListen := fs.String("p2p-listen", "127.0.0.1:26656", "P2P listen address")
	p2pURL := fs.String("p2p-url", "", "advertised P2P URL (defaults to http://<p2p-listen>)")
	metricsListen := fs.String("metrics-listen", "127.0.0.1:26660", "Prometheus /metrics listen address")
	blockTime := fs.String("block-time", "", "optional block_time duration override (e.g. 3s)")
	seedEnv := fs.String("seed-env", "", "optional environment variable holding deterministic master seed")
	seedFile := fs.String("seed-file", "", "optional file path holding deterministic master seed")
	derivePath := fs.String("derive-path", "", "optional deterministic key derivation path (defaults to m/0ai/<chain_id>/node/1 when seed is set)")
	sealedKeyPath := fs.String("sealed-key", "", "optional existing AES-256-GCM sealed key file")
	passEnv := fs.String("passphrase-env", "", "environment variable holding --sealed-key decryption passphrase")
	passFile := fs.String("passphrase-file", "", "file path holding --sealed-key decryption passphrase")
	sealPassEnv := fs.String("seal-passphrase-env", "", "environment variable holding passphrase to seal generated/derived node key")
	sealPassFile := fs.String("seal-passphrase-file", "", "file path holding passphrase to seal generated/derived node key")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cleanGenesis := filepath.Clean(strings.TrimSpace(*genesisPath))
	if strings.TrimSpace(*genesisPath) == "" {
		return errors.New("node join requires --genesis <genesis.json>")
	}
	cleanHome := filepath.Clean(strings.TrimSpace(*home))
	if strings.TrimSpace(*home) == "" {
		return errors.New("node join requires --home <dir>")
	}

	profile := strings.ToLower(strings.TrimSpace(*profileFlag))
	templateCfg, err := chain.DefaultValidatorValidatorNodeConfig(profile)
	if err != nil {
		return err
	}

	if err := chain.ValidateGenesisFile(cleanGenesis); err != nil {
		return fmt.Errorf("invalid genesis file: %w", err)
	}
	var genesis chain.GenesisConfig
	if err := readJSONFile(cleanGenesis, &genesis); err != nil {
		return err
	}

	hasSeed := strings.TrimSpace(*seedEnv) != "" || strings.TrimSpace(*seedFile) != ""
	hasExistingSealed := strings.TrimSpace(*sealedKeyPath) != ""
	hasSealPass := strings.TrimSpace(*sealPassEnv) != "" || strings.TrimSpace(*sealPassFile) != ""

	var (
		kp         chain.KeyPair
		sealed     bool
		sealedFile chain.SealedKeyFile
	)

	if hasExistingSealed {
		if hasSeed {
			return errors.New("node join: specify only one of --sealed-key or --seed-env/--seed-file")
		}
		sf, err := chain.LoadSealedKeyFile(*sealedKeyPath)
		if err != nil {
			return err
		}
		pEnv := strings.TrimSpace(*passEnv)
		pFile := strings.TrimSpace(*passFile)
		if pEnv == "" && pFile == "" {
			pEnv = strings.TrimSpace(*sealPassEnv)
			pFile = strings.TrimSpace(*sealPassFile)
		}
		passphrase, err := chain.ReadSecretFromEnvOrFile(pEnv, pFile, "node join sealed key passphrase")
		if err != nil {
			return err
		}
		kp, err = chain.UnsealKeyPair(sf, passphrase)
		if err != nil {
			return err
		}
		sealed = true
		sealedFile = sf
	} else {
		var sealPass []byte
		if hasSealPass {
			sealPass, err = chain.ReadSecretFromEnvOrFile(*sealPassEnv, *sealPassFile, "node join seal passphrase")
			if err != nil {
				return err
			}
		}
		if profile == chain.ProfileMainnet && len(sealPass) == 0 {
			return errors.New("node join with --profile mainnet requires --seal-passphrase-env or --seal-passphrase-file (or --sealed-key)")
		}
		if hasSeed {
			seed, err := chain.ReadSecretFromEnvOrFile(*seedEnv, *seedFile, "node join master seed")
			if err != nil {
				return err
			}
			dPath := strings.TrimSpace(*derivePath)
			if dPath == "" {
				dPath = fmt.Sprintf("m/0ai/%s/node/1", genesis.ChainID)
			}
			kp, err = chain.DeriveDeterministicKeyPair(seed, dPath, strings.TrimSpace(*moniker))
			if err != nil {
				return err
			}
		} else {
			kp, err = chain.GenerateKeyPair(strings.TrimSpace(*moniker))
			if err != nil {
				return err
			}
		}
		if len(sealPass) > 0 {
			sf, err := chain.SealKeyPair(kp, sealPass)
			if err != nil {
				return err
			}
			sealed = true
			sealedFile = sf
		}
	}

	var (
		keyFile         string
		genesisHashOut  string
		syncedFrom      = strings.TrimSpace(*syncFrom)
		syncedHeight    uint64
		syncedStateRoot string
		syncedBlockHash string
	)

	if syncedFrom != "" {
		bundle, err := chain.FetchLatestSnapshot(syncedFrom, nil)
		if err != nil {
			return fmt.Errorf("state sync fast-join failed: %w", err)
		}
		if err := chain.VerifyLatestSnapshotBundle(bundle, genesis.ChainID, ""); err != nil {
			return fmt.Errorf("state sync snapshot verification failed: %w", err)
		}
		if sealed {
			_, keyFile, err = chain.RestoreSnapshotSealed(cleanHome, genesis, bundle.Snapshot, sealedFile)
			if err != nil {
				return fmt.Errorf("restore sealed snapshot: %w", err)
			}
		} else {
			st, err := chain.RestoreSnapshot(cleanHome, genesis, bundle.Snapshot, kp)
			if err != nil {
				return fmt.Errorf("restore snapshot: %w", err)
			}
			keyFile = st.NodeKeyPath()
		}
		genesisHashOut = bundle.GenesisHash
		syncedHeight = bundle.Height
		syncedStateRoot = bundle.StateRoot
		syncedBlockHash = bundle.BlockHash
	} else {
		state, err := chain.NewStateFromGenesis(genesis)
		if err != nil {
			return err
		}
		stateRoot, err := state.StateRoot()
		if err != nil {
			return err
		}
		genesisBlock := chain.Block{
			Header: chain.BlockHeader{
				Height:    0,
				ChainID:   genesis.ChainID,
				Timestamp: genesis.GenesisTime,
				PrevHash:  chain.ZeroHash,
				StateRoot: stateRoot,
			},
			Transactions: []chain.Transaction{},
		}
		if err := genesisBlock.Sign(kp); err != nil {
			return fmt.Errorf("sign genesis block: %w", err)
		}

		if sealed {
			_, _, keyFile, err = chain.InitStoreWithGenesisBlockSealed(cleanHome, genesis, genesisBlock, sealedFile)
			if err != nil {
				return err
			}
		} else {
			st, _, err := chain.InitStoreWithGenesisBlock(cleanHome, genesis, genesisBlock, kp)
			if err != nil {
				return err
			}
			keyFile = st.NodeKeyPath()
		}
		genesisHashOut = genesisBlock.Hash
	}

	resolvedP2PListen := strings.TrimSpace(*p2pListen)
	resolvedP2PURL := strings.TrimSpace(*p2pURL)
	if resolvedP2PURL == "" {
		resolvedP2PURL = "http://" + resolvedP2PListen
	}
	peers := splitCSV(*peersCSV)
	if peers == nil {
		peers = []string{}
	}

	nodeCfg := templateCfg
	nodeCfg.ChainID = genesis.ChainID
	nodeCfg.Home = cleanHome
	nodeCfg.RPCAddr = strings.TrimSpace(*rpcAddr)
	nodeCfg.P2PListen = resolvedP2PListen
	nodeCfg.P2PURL = resolvedP2PURL
	nodeCfg.MetricsListen = strings.TrimSpace(*metricsListen)
	nodeCfg.Peers = peers
	if strings.TrimSpace(*blockTime) != "" {
		nodeCfg.BlockTime = strings.TrimSpace(*blockTime)
	}
	if sealed {
		nodeCfg.SealedKeyPath = "node_key.sealed.json"
		nodeCfg.SealedKeyFile = "node_key.sealed.json"
	} else {
		nodeCfg.SealedKeyPath = ""
		nodeCfg.SealedKeyFile = ""
	}

	if err := chain.ValidateValidatorValidatorNodeConfig(nodeCfg); err != nil {
		return fmt.Errorf("invalid joined node config: %w", err)
	}
	configFile := filepath.Join(cleanHome, "validator.json")
	if err := chain.SaveValidatorValidatorNodeConfig(configFile, nodeCfg); err != nil {
		return err
	}

	startCommand := fmt.Sprintf("0aid node start --config %s", configFile)
	if sealed {
		switch {
		case strings.TrimSpace(*sealPassEnv) != "":
			startCommand = fmt.Sprintf("0aid node start --config %s --passphrase-env %s", configFile, strings.TrimSpace(*sealPassEnv))
		case strings.TrimSpace(*passEnv) != "":
			startCommand = fmt.Sprintf("0aid node start --config %s --passphrase-env %s", configFile, strings.TrimSpace(*passEnv))
		case strings.TrimSpace(*sealPassFile) != "":
			startCommand = fmt.Sprintf("0aid node start --config %s --passphrase-file %s", configFile, strings.TrimSpace(*sealPassFile))
		case strings.TrimSpace(*passFile) != "":
			startCommand = fmt.Sprintf("0aid node start --config %s --passphrase-file %s", configFile, strings.TrimSpace(*passFile))
		default:
			startCommand = fmt.Sprintf("0aid node start --config %s --passphrase-env <ENV_VAR>", configFile)
		}
	}

	out := map[string]any{
		"joined":        true,
		"chain_id":      genesis.ChainID,
		"genesis_hash":  genesisHashOut,
		"home":          cleanHome,
		"address":       kp.Address,
		"pub_key":       kp.PubKeyHex(),
		"sealed":        sealed,
		"key_file":      keyFile,
		"config_file":   configFile,
		"peers":         peers,
		"start_command": startCommand,
	}
	if syncedFrom != "" {
		out["synced_from"] = syncedFrom
		out["synced_height"] = syncedHeight
		out["synced_state_root"] = syncedStateRoot
		out["synced_block_hash"] = syncedBlockHash
	}
	return printJSON(out)
}
