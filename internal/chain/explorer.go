package chain

import (
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// ExplorerCSP enforces a strict self-contained Content Security Policy for the embedded explorer UI.
const ExplorerCSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// ServeExplorerHTML serves the embedded pure-Go read-only Web Block Explorer & Operator Dashboard.
func ServeExplorerHTML(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", ExplorerCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(explorerHTML))
}

func (n *Node) registerExplorerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/explorer", ServeExplorerHTML)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		http.Redirect(w, r, "/explorer", http.StatusFound)
	})
}

// NewExplorerProxyHandler returns a strictly read-only HTTP handler that serves the embedded
// explorer UI at /explorer (and redirects / -> /explorer) while reverse-proxying read-only
// GET/HEAD RPC queries to targetRPC. Mutating methods (POST/PUT/DELETE/PATCH) are rejected with 405.
func NewExplorerProxyHandler(targetRPC string) (http.Handler, error) {
	clean := strings.TrimSpace(targetRPC)
	if clean == "" {
		return nil, errors.New("target RPC URL is required")
	}
	parsed, err := url.Parse(clean)
	if err != nil {
		return nil, err
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || strings.TrimSpace(parsed.Host) == "" {
		return nil, errors.New("target RPC URL must be a valid http:// or https:// URL with a host")
	}

	proxy := httputil.NewSingleHostReverseProxy(parsed)
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = parsed.Host
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, proxyErr error) {
		writeRPCError(w, http.StatusBadGateway, "upstream rpc error: "+proxyErr.Error())
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/explorer", ServeExplorerHTML)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "explorer proxy is strictly read-only")
			return
		}
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/explorer", http.StatusFound)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	return mux, nil
}

const explorerHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>0AI Assurance Chain Explorer</title>
<style>
  :root {
    --bg: #0b0f17;
    --surface: #121826;
    --surface-2: #192235;
    --border: #25324a;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --accent: #38bdf8;
    --green: #22c55e;
    --amber: #f59e0b;
    --red: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 16px 24px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
    z-index: 10;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 700;
    font-size: 17px;
    letter-spacing: 0.2px;
  }
  .brand-dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--accent);
    box-shadow: 0 0 10px var(--accent);
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  button, input, select {
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 12px;
    font-size: 13px;
    font-family: inherit;
  }
  button { cursor: pointer; font-weight: 600; }
  button:hover { border-color: var(--accent); color: var(--accent); }
  button.active { background: var(--accent); color: #06131f; border-color: var(--accent); }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    border: 1px solid var(--border);
  }
  .badge-green { background: rgba(34,197,94,0.15); color: var(--green); border-color: rgba(34,197,94,0.4); }
  .badge-amber { background: rgba(245,158,11,0.15); color: var(--amber); border-color: rgba(245,158,11,0.4); }
  .badge-red { background: rgba(239,68,68,0.15); color: var(--red); border-color: rgba(239,68,68,0.4); }
  .badge-blue { background: rgba(56,189,248,0.15); color: var(--accent); border-color: rgba(56,189,248,0.4); }
  main { max-width: 1400px; margin: 0 auto; padding: 20px 24px 48px; }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .kpi {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }
  .kpi-value { font-size: 20px; font-weight: 700; margin-top: 4px; word-break: break-all; }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 2px; font-family: var(--mono); }
  .tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 10px;
    margin-bottom: 18px;
  }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
    margin-bottom: 16px;
  }
  .card-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
  }
  .card-title { font-size: 15px; font-weight: 700; margin: 0; }
  .filter-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td {
    text-align: left;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }
  tr:hover td { background: rgba(56,189,248,0.04); }
  .mono { font-family: var(--mono); font-size: 12px; }
  .proof-btn { padding: 2px 8px; font-size: 11px; }
  .proof-panel { margin-top: 12px; border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: var(--surface-2); }
  .proof-steps { margin: 8px 0 0; padding-left: 20px; font-family: var(--mono); font-size: 12px; word-break: break-all; }
  .proof-note { color: var(--muted); font-size: 12px; margin-top: 6px; }
  .empty { color: var(--muted); padding: 14px 4px; font-style: italic; }
  .kv-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px;
  }
  .kv-item { background: var(--surface-2); border-radius: 8px; padding: 10px 12px; }
  .kv-k { font-size: 11px; color: var(--muted); text-transform: uppercase; }
  .kv-v { font-family: var(--mono); font-size: 13px; margin-top: 3px; word-break: break-all; }
  pre.metrics-box {
    background: #070b12;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    max-height: 440px;
    overflow: auto;
    font-family: var(--mono);
    font-size: 12px;
    white-space: pre-wrap;
    margin: 0;
  }
  .error-banner {
    display: none;
    background: rgba(239,68,68,0.12);
    border: 1px solid rgba(239,68,68,0.4);
    color: var(--red);
    padding: 10px 14px;
    border-radius: 8px;
    margin-bottom: 14px;
  }
  .copy-btn {
    padding: 2px 7px;
    font-size: 11px;
    margin-left: 6px;
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="brand-dot"></span>
    <span>0AI Assurance Chain Explorer</span>
    <span id="hdr-chain-id" class="badge badge-blue">loading...</span>
    <span id="hdr-version" class="badge" title="Node release version" style="display:none"></span>
    <span id="hdr-status" class="badge badge-green">ACTIVE</span>
    <span id="hdr-role" class="badge" title="Node operational role" style="display:none"></span>
    <span id="hdr-signer" class="badge" title="Consensus signer backend" style="display:none"></span>
    <span id="sse-badge" class="badge" title="Live Server-Sent Events stream">SSE: connecting</span>
  </div>
  <div class="controls">
    <span id="verify-badge" class="badge">Unverified</span>
    <button id="btn-verify" type="button">Verify Chain</button>
    <button id="btn-auto" type="button" class="active">Auto-Refresh: ON (3s)</button>
    <button id="btn-refresh" type="button">Refresh</button>
  </div>
</header>

<main>
  <div id="err-banner" class="error-banner"></div>

  <section class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Chain ID</div>
      <div id="kpi-chain" class="kpi-value mono">-</div>
      <div id="kpi-denom" class="kpi-sub">-</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Block Height</div>
      <div id="kpi-height" class="kpi-value">-</div>
      <div id="kpi-mempool" class="kpi-sub">Mempool: 0</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Peers Connected</div>
      <div id="kpi-peers" class="kpi-value">-</div>
      <div id="kpi-validators" class="kpi-sub">Validators: 0</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Voting Power (Quorum / Total)</div>
      <div id="kpi-power" class="kpi-value">-</div>
      <div id="kpi-proposer" class="kpi-sub">Next: -</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Treasury Balance</div>
      <div id="kpi-treasury" class="kpi-value">-</div>
      <div id="kpi-accounts" class="kpi-sub">Accounts: 0</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Chain Status</div>
      <div id="kpi-paused" class="kpi-value">-</div>
      <div id="kpi-updated" class="kpi-sub">Updated: -</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">State Root</div>
      <div class="kpi-value mono">
        <span id="kpi-root">-</span>
        <button id="btn-copy-root" type="button" class="copy-btn">Copy</button>
      </div>
      <div id="kpi-blockhash" class="kpi-sub">Block: -</div>
    </div>
  </section>

  <nav class="tabs" role="tablist">
    <button type="button" class="tab-btn active" data-tab="blocks">Blocks &amp; Transactions</button>
    <button type="button" class="tab-btn" data-tab="validators">Validators &amp; Consensus</button>
    <button type="button" class="tab-btn" data-tab="governance">Governance &amp; Signers</button>
    <button type="button" class="tab-btn" data-tab="registry">Service Registry &amp; Attestations</button>
    <button type="button" class="tab-btn" data-tab="security">Security &amp; Audits</button>
    <button type="button" class="tab-btn" data-tab="multisig">Multisig &amp; Checkpoints</button>
    <button type="button" class="tab-btn" data-tab="snapshots">Snapshots &amp; Metrics</button>
  </nav>

  <section id="tab-blocks" class="tab-panel active">
    <div class="card" id="federation-card">
      <div class="card-head">
        <h2 class="card-title">Multi-Chain Federation &amp; Light-Client Proofs (/federation/*)</h2>
        <div class="filter-bar">
          <span id="federation-badge" class="badge badge-blue">Peers: 0 | Proofs: 0</span>
          <button id="btn-export-lc-proof" type="button">Inspect Latest Light-Client Proof</button>
          <button id="btn-download-lc-proof" type="button" hidden>Download JSON</button>
        </div>
      </div>
      <div class="table-wrap"><table id="tbl-federated-chains"></table></div>
      <div class="table-wrap" style="margin-top: 10px;"><table id="tbl-federated-proofs"></table></div>
      <pre id="lc-proof-pre" class="mono" style="margin-top: 10px; max-height: 260px; overflow: auto; white-space: pre-wrap; display: none;"></pre>
    </div>
    <div class="card" id="upgrade-plan-card">
      <div class="card-head">
        <h2 class="card-title">Upgrade Plan (/upgrade/plan)</h2>
        <span id="upgrade-plan-badge" class="badge">No upgrade scheduled</span>
      </div>
      <div id="upgrade-plan-kv" class="kv-grid"></div>
      <div class="table-wrap"><table id="tbl-upgrade-history"></table></div>
    </div>
    <div class="card" id="fee-market-card">
      <div class="card-head">
        <h2 class="card-title">Fee Market (/fees)</h2>
        <span id="fee-market-badge" class="badge badge-blue">Base: -</span>
      </div>
      <div id="fee-market-kv" class="kv-grid"></div>
    </div>
    <div class="card" id="tx-receipt-card">
      <div class="card-head">
        <h2 class="card-title">Tx Receipt Lookup (/txs/&lt;hash&gt;/receipt)</h2>
        <div class="filter-bar">
          <input id="receipt-hash-input" type="text" placeholder="Enter committed tx hash">
          <button id="btn-receipt-lookup" type="button">Lookup Receipt</button>
          <span id="receipt-badge" class="badge">Idle</span>
        </div>
      </div>
      <div id="receipt-summary" class="kv-grid"></div>
      <div class="table-wrap"><table id="tbl-receipt-events"></table></div>
    </div>
    <div class="card" id="p2p-sync-card">
      <div class="card-head">
        <h2 class="card-title">P2P Peers &amp; Sync (/p2p/peers)</h2>
        <span id="p2p-sync-badge" class="badge badge-blue">Connected: 0</span>
      </div>
      <div id="p2p-sync-kv" class="kv-grid"></div>
    </div>
    <div class="card" id="live-block-diff-card">
      <div class="card-head">
        <h2 class="card-title">Live Block Diff</h2>
        <span id="block-diff-badge" class="badge">Awaiting blocks</span>
      </div>
      <div class="table-wrap"><table id="tbl-block-diff"></table></div>
    </div>
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Recent Blocks</h2>
        <span id="blocks-count" class="mono"></span>
      </div>
      <div class="table-wrap"><table id="tbl-blocks"></table></div>
    </div>
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Live Transactions (/indexer/txs)</h2>
        <div class="filter-bar">
          <input id="tx-filter-addr" type="text" placeholder="Filter by address">
          <input id="tx-filter-type" type="text" placeholder="Filter by tx type">
          <button id="btn-tx-filter" type="button">Filter</button>
          <button id="btn-tx-clear" type="button">Clear</button>
        </div>
      </div>
      <div class="table-wrap"><table id="tbl-txs"></table></div>
      <div id="proof-panel" class="proof-panel" hidden>
        <div class="card-head"><h2 class="card-title">Transaction Merkle Inclusion Proof</h2><span id="proof-badge" class="badge">Not verified</span></div>
        <div id="proof-summary" class="kv-grid"></div>
        <ol id="proof-steps" class="proof-steps"></ol>
        <div id="proof-commit" class="proof-note"></div>
      </div>
    </div>
  </section>

  <section id="tab-validators" class="tab-panel">
    <div class="card">
      <div class="card-head"><h2 class="card-title">Consensus Summary</h2></div>
      <div id="consensus-kv" class="kv-grid"></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Validators</h2></div>
      <div class="table-wrap"><table id="tbl-validators"></table></div>
    </div>
    <div class="card" id="key-rotations-card">
      <div class="card-head">
        <h2 class="card-title">Validator Key Rotations (/validators/key-rotations)</h2>
        <span id="key-rotations-badge" class="badge badge-blue">Rotations: 0</span>
      </div>
      <div class="table-wrap"><table id="tbl-key-rotations"></table></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Slashing &amp; Equivocation Evidence</h2><span id="slashing-summary" class="badge badge-blue">Total slashed: 0</span></div>
      <div class="table-wrap"><table id="tbl-slashing"></table></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Active Delegations (/staking/delegations)</h2></div>
      <div class="table-wrap"><table id="tbl-staking-delegations"></table></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Unbonding Queue (/staking/unbonding)</h2></div>
      <div class="table-wrap"><table id="tbl-staking-unbonding"></table></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Claimable Staking Rewards (/staking/rewards)</h2><span id="staking-rewards-summary" class="badge badge-blue">Total accrued: 0</span></div>
      <div class="table-wrap"><table id="tbl-staking-rewards"></table></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">P2P Peers (/p2p/peers)</h2></div>
      <div class="table-wrap"><table id="tbl-peers"></table></div>
    </div>
  </section>

  <section id="tab-governance" class="tab-panel">
    <div class="card">
      <div class="card-head"><h2 class="card-title">On-Chain Checkpoint Signers (/gov/signers)</h2></div>
      <div id="signers-kv" class="kv-grid"></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Governance Proposals (/gov/proposals)</h2></div>
      <div class="table-wrap"><table id="tbl-proposals"></table></div>
    </div>
  </section>

  <section id="tab-registry" class="tab-panel">
    <div class="card">
      <div class="card-head"><h2 class="card-title">Registered Services (/registry/services)</h2></div>
      <div class="table-wrap"><table id="tbl-services"></table></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Service Releases &amp; Release-Gating (/registry/releases)</h2></div>
      <div class="table-wrap"><table id="tbl-releases"></table></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Assurance Attestations (/attestations)</h2></div>
      <div class="table-wrap"><table id="tbl-attestations"></table></div>
    </div>
  </section>

  <section id="tab-security" class="tab-panel">
    <div class="card">
      <div class="card-head"><h2 class="card-title">Security Posture &amp; Release Gates (/security/posture)</h2></div>
      <div id="posture-kv" class="kv-grid"></div>
      <div id="gate-pills" class="filter-bar" style="margin-top: 12px;"></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Authorized Security-Testing Scopes (/security/scopes)</h2></div>
      <div class="table-wrap"><table id="tbl-scopes"></table></div>
    </div>
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Hash-Only CVD Findings (/security/findings)</h2>
        <div class="filter-bar">
          <label for="finding-filter-severity">Severity</label>
          <select id="finding-filter-severity">
            <option value="">All</option>
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
            <option value="info">info</option>
          </select>
          <label for="finding-filter-status">Status</label>
          <select id="finding-filter-status">
            <option value="">All</option>
            <option value="reported">reported</option>
            <option value="triaged">triaged</option>
            <option value="patched">patched</option>
            <option value="verified">verified</option>
            <option value="disputed">disputed</option>
          </select>
        </div>
      </div>
      <div class="table-wrap"><table id="tbl-findings"></table></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Compliance Policies (/policies)</h2><span id="policies-summary" class="badge badge-blue">0 policies</span></div>
      <div class="table-wrap"><table id="tbl-policies"></table></div>
    </div>
  </section>

  <section id="tab-multisig" class="tab-panel">
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Latest BFT Checkpoint (/checkpoint/latest)</h2>
        <button type="button" class="proof-btn" id="btn-copy-checkpoint">Copy Hash</button>
      </div>
      <div id="checkpoint-kv" class="kv-grid"></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">M-of-N Multisig Vaults (/multisig/accounts)</h2></div>
      <div class="table-wrap"><table id="tbl-multisig-accounts"></table></div>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Multisig Spend Proposals (/multisig/proposals)</h2></div>
      <div class="table-wrap"><table id="tbl-multisig-proposals"></table></div>
    </div>
  </section>

  <section id="tab-snapshots" class="tab-panel">
    <div class="card">
      <div class="card-head"><h2 class="card-title">Verifiable State Snapshots (/snapshots)</h2></div>
      <div class="table-wrap"><table id="tbl-snapshots"></table></div>
    </div>
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Prometheus Metrics (/metrics)</h2>
        <input id="metrics-filter" type="text" placeholder="Filter metric lines...">
      </div>
      <pre id="metrics-pre" class="metrics-box">Loading metrics...</pre>
    </div>
    <div class="card">
      <div class="card-head"><h2 class="card-title">Webhook Alerts (/webhooks/status)</h2><span id="webhooks-summary" class="badge badge-blue">Disabled</span></div>
      <div id="webhooks-kv" class="kv-grid"></div>
      <div class="table-wrap"><table id="tbl-webhooks"></table></div>
    </div>
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Modules &amp; Audit Invariants (/modules)</h2>
        <div style="display:flex;gap:8px;align-items:center;">
          <span id="invariants-badge" class="badge badge-blue">Checking...</span>
          <a href="/audit/bundle" target="_blank" rel="noopener noreferrer" class="btn" style="text-decoration:none;">Download Audit Bundle (/audit/bundle)</a>
        </div>
      </div>
      <div id="invariants-kv" class="kv-grid"></div>
      <div class="table-wrap"><table id="tbl-modules"></table></div>
    </div>
  </section>
</main>

<script>
(function() {
  "use strict";

  var state = {
    blockDiffs: [],
    autoRefresh: true,
    timer: null,
    fullStateRoot: "",
    rawMetrics: "",
    txAddr: "",
    txType: "",
    findings: [],
    findingSeverity: "",
    findingStatus: "",
    denom: "u0aig",
    checkpointHash: ""
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function shortHash(s, n) {
    if (!s) return "-";
    var k = n || 14;
    if (s.length <= k) return s;
    return s.slice(0, k) + "...";
  }

  function fmtNum(v) {
    if (v === undefined || v === null) return "0";
    var num = Number(v);
    if (!Number.isFinite(num)) return String(v);
    return num.toLocaleString();
  }

  function makeBadge(text, variant) {
    var cls = "badge";
    if (variant) cls += " badge-" + variant;
    return el("span", cls, text);
  }

  function severityVariant(s) {
    var v = String(s || "").toLowerCase();
    if (v === "critical" || v === "high") return "red";
    if (v === "medium") return "amber";
    if (v === "low") return "blue";
    return "blue";
  }

  function findingStatusVariant(s) {
    var v = String(s || "").toLowerCase();
    if (v === "verified" || v === "patched") return "green";
    if (v === "reported" || v === "triaged") return "amber";
    if (v === "disputed") return "red";
    return "blue";
  }

  function statusVariant(s) {
    var v = String(s || "").toLowerCase();
    if (v === "active" || v === "passed" || v === "pass" || v === "finalized" || v === "activated" || v === "true") return "green";
    if (v === "paused" || v === "pending" || v === "voting" || v === "proposed" || v === "appealed") return "amber";
    if (v === "rejected" || v === "failed" || v === "fail" || v === "retired" || v === "revoked" || v === "false") return "red";
    return "blue";
  }

  function renderTable(tableId, columns, rows, emptyText) {
    var tbl = document.getElementById(tableId);
    clearNode(tbl);
    var thead = el("thead");
    var hr = el("tr");
    columns.forEach(function(c) { hr.appendChild(el("th", "", c)); });
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el("tbody");
    if (!rows || rows.length === 0) {
      var er = el("tr");
      var td = el("td", "empty", emptyText || "No records");
      td.colSpan = columns.length;
      er.appendChild(td);
      tbody.appendChild(er);
    } else {
      rows.forEach(function(row) {
        var tr = el("tr");
        row.forEach(function(cell) {
          var td = el("td");
          if (cell instanceof Node) {
            td.appendChild(cell);
          } else if (cell && typeof cell === "object" && cell.mono) {
            td.className = "mono";
            td.textContent = String(cell.text || "-");
            if (cell.title) td.title = String(cell.title);
          } else {
            td.textContent = (cell === undefined || cell === null || cell === "") ? "-" : String(cell);
          }
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    tbl.appendChild(tbody);
  }

  function renderKV(containerId, items) {
    var box = document.getElementById(containerId);
    clearNode(box);
    items.forEach(function(pair) {
      var item = el("div", "kv-item");
      item.appendChild(el("div", "kv-k", pair[0]));
      item.appendChild(el("div", "kv-v", pair[1]));
      box.appendChild(item);
    });
  }

  async function fetchJSON(url) {
    var res = await fetch(url, { cache: "no-store" });
    if (!res.ok) throw new Error(url + " -> HTTP " + res.status);
    return res.json();
  }

  async function fetchText(url) {
    var res = await fetch(url, { cache: "no-store" });
    if (!res.ok) throw new Error(url + " -> HTTP " + res.status);
    return res.text();
  }

  function renderMetrics() {
    var pre = document.getElementById("metrics-pre");
    var q = (document.getElementById("metrics-filter").value || "").trim().toLowerCase();
    if (!q) {
      pre.textContent = state.rawMetrics || "(no metrics)";
      return;
    }
    var lines = (state.rawMetrics || "").split("\n").filter(function(l) {
      return l.toLowerCase().indexOf(q) !== -1;
    });
    pre.textContent = lines.length ? lines.join("\n") : "(no matching metrics)";
  }

  async function refreshAll() {
    var banner = document.getElementById("err-banner");
    try {
      var txQuery = "/indexer/txs?limit=50";
      if (state.txAddr) txQuery += "&address=" + encodeURIComponent(state.txAddr);
      if (state.txType) txQuery += "&type=" + encodeURIComponent(state.txType);

      var results = await Promise.all([
        fetchJSON("/status"),
        fetchJSON("/params"),
        fetchJSON("/consensus"),
        fetchJSON("/blocks?limit=25"),
        fetchJSON(txQuery),
        fetchJSON("/validators"),
        fetchJSON("/p2p/peers"),
        fetchJSON("/gov/proposals"),
        fetchJSON("/gov/signers"),
        fetchJSON("/registry/services"),
        fetchJSON("/registry/releases"),
        fetchJSON("/attestations"),
        fetchJSON("/snapshots"),
        fetchText("/metrics"),
        fetchJSON("/security/scopes"),
        fetchJSON("/security/findings"),
        fetchJSON("/security/posture"),
        fetchJSON("/slashing/evidence"),
        fetchJSON("/multisig/accounts").catch(function() { return { accounts: [] }; }),
        fetchJSON("/multisig/proposals").catch(function() { return { proposals: [] }; }),
        fetchJSON("/checkpoint/latest").catch(function() { return null; }),
        fetchJSON("/staking/delegations").catch(function() { return { delegations: [] }; }),
        fetchJSON("/staking/unbonding").catch(function() { return { unbonding: [] }; }),
        fetchJSON("/staking/rewards").catch(function() { return { rewards: [], total_accrued: 0 }; }),
        fetchJSON("/webhooks/status").catch(function() { return { enabled: false, targets: [], total_delivered: 0, total_failed: 0, total_dropped: 0 }; }),
        fetchJSON("/policies").catch(function() { return { policies: [] }; }),
        fetchJSON("/modules").catch(function() { return { modules: [] }; }),
        fetchJSON("/modules/invariants").catch(function() { return { healthy: false, checked_at_height: 0, checks: [] }; }),
        fetchJSON("/fees").catch(function() { return null; }),
        fetchJSON("/upgrade/plan").catch(function() { return null; }),
        fetchJSON("/validators/key-rotations").catch(function() { return { rotations: [] }; }),
        fetchJSON("/federation/chains").catch(function() { return { chains: [] }; }),
        fetchJSON("/federation/proofs").catch(function() { return { proofs: [] }; })
      ]);

      var st = results[0] || {};
      var params = results[1] || {};
      var cons = results[2] || {};
      var blocksResp = results[3] || {};
      var txsResp = results[4] || {};
      var valsResp = results[5] || {};
      var peersResp = results[6] || {};
      var propsResp = results[7] || {};
      var signersResp = results[8] || {};
      var svcsResp = results[9] || {};
      var relsResp = results[10] || {};
      var attsResp = results[11] || {};
      var snapsResp = results[12] || {};
      state.rawMetrics = results[13] || "";
      var scopesResp = results[14] || {};
      var findingsResp = results[15] || {};
      var postureResp = results[16] || {};

      banner.style.display = "none";
      banner.textContent = "";

      var paused = Boolean(params.paused);
      var denom = st.base_denom || params.base_denom || "u0aig";
      state.denom = denom;

      document.getElementById("hdr-chain-id").textContent = st.chain_id || "-";
      var hdrVer = document.getElementById("hdr-version");
      if (hdrVer) {
        if (st.version) {
          hdrVer.textContent = (st.commit && st.commit !== "unknown") ? (st.version + " (" + st.commit + ")") : st.version;
          hdrVer.title = "Version: " + st.version + (st.commit ? " | Commit: " + st.commit : "");
          hdrVer.style.display = "inline-flex";
        } else {
          hdrVer.style.display = "none";
        }
      }
      var hdrStatus = document.getElementById("hdr-status");
      hdrStatus.textContent = paused ? "PAUSED" : "ACTIVE";
      hdrStatus.className = "badge " + (paused ? "badge-amber" : "badge-green");
      var hdrRole = document.getElementById("hdr-role");
      if (hdrRole) {
        if (st.node_role) {
          hdrRole.textContent = "Role: " + st.node_role;
          hdrRole.className = "badge " + (st.node_role === "sentry" ? "badge-amber" : "badge-blue");
          hdrRole.style.display = "inline-flex";
        } else {
          hdrRole.style.display = "none";
        }
      }
      var hdrSigner = document.getElementById("hdr-signer");
      if (hdrSigner) {
        if (st.signer_backend) {
          hdrSigner.textContent = "Signer: " + st.signer_backend;
          hdrSigner.className = "badge " + (st.signer_backend === "external-unix" ? "badge-green" : "badge-blue");
          hdrSigner.style.display = "inline-flex";
        } else {
          hdrSigner.style.display = "none";
        }
      }

      document.getElementById("kpi-chain").textContent = st.chain_id || "-";
      document.getElementById("kpi-denom").textContent = "Denom: " + denom;
      document.getElementById("kpi-height").textContent = fmtNum(st.height);
      document.getElementById("kpi-mempool").textContent = "Mempool: " + fmtNum(st.mempool_size);
      document.getElementById("kpi-peers").textContent = fmtNum(st.peer_count);
      document.getElementById("kpi-validators").textContent = "Validators: " + fmtNum(st.validator_count);
      document.getElementById("kpi-power").textContent = fmtNum(st.quorum_voting_power) + " / " + fmtNum(st.total_voting_power);
      document.getElementById("kpi-proposer").textContent = "Next: " + shortHash(cons.next_proposer_id || st.next_proposer, 18);
      document.getElementById("kpi-treasury").textContent = fmtNum(params.treasury_balance) + " " + denom;
      document.getElementById("kpi-accounts").textContent = "Accounts: " + fmtNum(st.account_count);
      document.getElementById("kpi-paused").textContent = paused ? "PAUSED" : "ACTIVE";
      document.getElementById("kpi-updated").textContent = "Updated: " + new Date().toLocaleTimeString();

      state.fullStateRoot = st.state_root || "";
      var rootEl = document.getElementById("kpi-root");
      rootEl.textContent = shortHash(state.fullStateRoot, 14);
      rootEl.title = state.fullStateRoot;
      document.getElementById("kpi-blockhash").textContent = "Block: " + shortHash(st.last_block_hash, 14);

      // Blocks table (newest first)
      var blocks = (blocksResp.blocks || []).slice().reverse();
      document.getElementById("blocks-count").textContent = "Showing " + blocks.length + " of " + fmtNum(blocksResp.total);
      renderTable("tbl-blocks", ["Height", "Block Hash", "Proposer", "Txs", "BFT Commit", "Timestamp"], blocks.map(function(b) {
        var hdr = b.header || {};
        var commitTxt = b.commit ? ((b.commit.votes ? b.commit.votes.length : 0) + " votes (r" + (b.commit.round || 0) + ")") : "genesis/single";
        return [
          fmtNum(hdr.height),
          { mono: true, text: shortHash(b.hash, 16), title: b.hash },
          { mono: true, text: shortHash(hdr.proposer, 16), title: hdr.proposer },
          fmtNum((b.transactions || []).length),
          commitTxt,
          { mono: true, text: hdr.timestamp || "-" }
        ];
      }), "No blocks yet");

      // Indexed Txs table
      var txs = txsResp.transactions || txsResp.txs || [];
      renderTable("tbl-txs", ["Height", "Tx Hash", "Type", "From", "Fee", "Timestamp", "Proof"], txs.map(function(t) {
        return [
          fmtNum(t.height),
          { mono: true, text: shortHash(t.tx_hash, 16), title: t.tx_hash },
          makeBadge(t.type || "-", "blue"),
          { mono: true, text: shortHash(t.from, 16), title: t.from },
          fmtNum(t.fee) + " " + denom,
          { mono: true, text: t.timestamp || "-" },
          makeProofButton(t.tx_hash)
        ];
      }), "No matching transactions");

      // Consensus & Validators
      renderKV("consensus-kv", [
        ["Next Proposer ID", cons.next_proposer_id || "-"],
        ["Next Proposer Address", cons.next_proposer || "-"],
        ["Round", String(cons.round || 0)],
        ["Total Voting Power", fmtNum(cons.total_voting_power)],
        ["Quorum Voting Power", fmtNum(cons.quorum_voting_power)],
        ["Proposal Bond", fmtNum(params.proposal_bond) + " " + denom]
      ]);

      var vals = valsResp.validators || [];
      var totalPower = Number(cons.total_voting_power || 0);
      renderTable("tbl-validators", ["ID", "Moniker", "Address", "Voting Power", "Share", "Self Bond", "Status", "Slash Count"], vals.map(function(v) {
        var share = totalPower > 0 ? ((Number(v.voting_power || 0) / totalPower) * 100).toFixed(2) + "%" : "0.00%";
        var statusBadge = v.jailed ? makeBadge("JAILED", "amber") : makeBadge(v.active ? "ACTIVE" : "INACTIVE", v.active ? "green" : "red");
        return [
          { mono: true, text: v.id || "-" },
          v.moniker || "-",
          { mono: true, text: shortHash(v.address, 16), title: v.address },
          fmtNum(v.voting_power),
          share,
          fmtNum(v.self_bond) + " " + denom,
          statusBadge,
          fmtNum(v.slash_count || 0)
        ];
      }), "No validators registered");

      var slashResp = results[17] || {};
      var evidence = slashResp.evidence || [];
      document.getElementById("slashing-summary").textContent = "Evidence: " + fmtNum(evidence.length) + " | Jailed: " + fmtNum((slashResp.jailed_validators || []).length) + " | Total slashed: " + fmtNum(slashResp.total_slashed_u0aig) + " " + denom;
      renderTable("tbl-slashing", ["Evidence ID", "Validator", "Height", "Kind", "Block A", "Block B", "Slashed", "Submitted By", "Recorded"], evidence.map(function(ev) {
        return [
          { mono: true, text: ev.evidence_id || "-" },
          { mono: true, text: ev.validator_id || shortHash(ev.validator, 16), title: ev.validator },
          fmtNum(ev.height),
          makeBadge(ev.kind || "-", "red"),
          { mono: true, text: shortHash(ev.block_hash_a, 14), title: ev.block_hash_a },
          { mono: true, text: shortHash(ev.block_hash_b, 14), title: ev.block_hash_b },
          fmtNum(ev.slashed_amount) + " " + denom,
          { mono: true, text: shortHash(ev.submitted_by, 14), title: ev.submitted_by },
          fmtNum(ev.recorded_height)
        ];
      }), "No equivocation evidence recorded");

      renderFeeMarket(results[28], denom);
      renderUpgradePlan(results[29]);
      renderKeyRotations(results[30]);

      var peers = peersResp.peers || [];
      var configuredPeers = peersResp.configured_peers || [];
      var discoveredPeers = peersResp.discovered_peers || [];
      var connectedCount = typeof peersResp.connected_count === "number" ? peersResp.connected_count : peers.filter(function(p) { return p.connected; }).length;
      var p2pBadge = document.getElementById("p2p-sync-badge");
      if (p2pBadge) {
        p2pBadge.textContent = "Connected: " + fmtNum(connectedCount);
        p2pBadge.className = "badge " + (connectedCount > 0 ? "badge-green" : "badge-blue");
      }
      renderKV("p2p-sync-kv", [
        ["Self P2P", peersResp.self || st.p2p_url || "-"],
        ["Connected Peers", fmtNum(connectedCount)],
        ["Configured Peers", configuredPeers.length > 0 ? (configuredPeers.length + " (" + configuredPeers.join(", ") + ")") : "0"],
        ["Discovered Peers (PEX)", discoveredPeers.length > 0 ? (discoveredPeers.length + " (" + discoveredPeers.join(", ") + ")") : "0"]
      ]);
      renderTable("tbl-peers", ["P2P URL", "Source", "Status", "Height", "Last Seen", "Node ID"], peers.map(function(p) {
        var srcLabel = p.source || "discovered";
        var srcVariant = srcLabel === "configured" ? "blue" : "green";
        return [
          { mono: true, text: p.p2p_url || "-" },
          makeBadge(srcLabel, srcVariant),
          makeBadge(p.connected ? "connected" : "disconnected", p.connected ? "green" : "amber"),
          fmtNum(p.height),
          { mono: true, text: p.last_seen || "-" },
          { mono: true, text: shortHash(p.node_id, 16), title: p.node_id }
        ];
      }), "No connected P2P peers");

      // Seed Live Block Diff table from recent blocks when SSE has not pushed newer diffs yet
      var recentBlocks = (blocksResp.blocks || []).slice().sort(function(a, b) {
        return Number((a.header && a.header.height) || 0) - Number((b.header && b.header.height) || 0);
      });
      if (recentBlocks.length > 0) {
        var seededDiffs = [];
        for (var bi = recentBlocks.length - 1; bi >= 0 && seededDiffs.length < 10; bi--) {
          var curB = recentBlocks[bi];
          var prevB = bi > 0 ? recentBlocks[bi - 1] : null;
          var curH = Number((curB.header && curB.header.height) || 0);
          var prevH = prevB ? Number((prevB.header && prevB.header.height) || 0) : Math.max(0, curH - 1);
          seededDiffs.push({
            height: curH,
            delta: curH - prevH,
            tx_count: Array.isArray(curB.transactions) ? curB.transactions.length : 0,
            prev_state_root: prevB && prevB.header ? (prevB.header.state_root || "-") : "-",
            state_root: curB.header ? (curB.header.state_root || "-") : "-",
            timestamp: curB.header ? (curB.header.timestamp || "-") : "-"
          });
        }
        state.blockDiffs = seededDiffs;
        renderBlockDiffs();
      }

      // Governance & Signers
      renderKV("signers-kv", [
        ["Signer Epoch", fmtNum(signersResp.signer_epoch)],
        ["Policy Digest", signersResp.signer_policy_digest || "-"],
        ["Active Signers", (signersResp.active_signers || []).join(", ") || "(none)"],
        ["Rotations Recorded", fmtNum((signersResp.rotations || []).length)]
      ]);

      var props = propsResp.proposals || [];
      renderTable("tbl-proposals", ["ID", "Title", "Action", "Status", "Tally (Y / N / V / A)", "Executed Height"], props.map(function(p) {
        var t = p.tally || {};
        var actionType = (p.action && p.action.type) ? p.action.type : (p.category || "text");
        var tallyStr = fmtNum(t.yes) + " / " + fmtNum(t.no) + " / " + fmtNum(t.veto) + " / " + fmtNum(t.abstain);
        return [
          "#" + fmtNum(p.id),
          p.title || "-",
          makeBadge(actionType, "blue"),
          makeBadge(p.status || "-", statusVariant(p.status)),
          { mono: true, text: tallyStr },
          p.executed ? fmtNum(p.executed_height) : "-"
        ];
      }), "No governance proposals");

      // Registry & Attestations
      var svcs = svcsResp.services || [];
      renderTable("tbl-services", ["Service ID", "Name", "Owner", "Status", "Created Height"], svcs.map(function(s) {
        return [
          { mono: true, text: s.service_id || "-" },
          s.name || "-",
          { mono: true, text: shortHash(s.owner, 16), title: s.owner },
          makeBadge(s.status || "-", statusVariant(s.status)),
          fmtNum(s.created_height)
        ];
      }), "No registered services");

      var rels = relsResp.releases || [];
      renderTable("tbl-releases", ["Service ID", "Version", "Artifact Digest", "Status", "Attestation", "Activated Height"], rels.map(function(r) {
        return [
          { mono: true, text: r.service_id || "-" },
          { mono: true, text: r.version || "-" },
          { mono: true, text: shortHash(r.artifact_digest, 18), title: r.artifact_digest },
          makeBadge(r.status || "-", statusVariant(r.status)),
          { mono: true, text: r.attestation_id || "-" },
          r.activated_height ? fmtNum(r.activated_height) : "-"
        ];
      }), "No service releases");

      var atts = attsResp.attestations || [];
      renderTable("tbl-attestations", ["ID", "Service / Version", "Auditor", "Verdict", "Status", "Bond", "Appeal Deadline"], atts.map(function(a) {
        return [
          { mono: true, text: a.id || "-" },
          { mono: true, text: (a.service_id || "-") + "@" + (a.release_version || "-") },
          { mono: true, text: shortHash(a.auditor, 16), title: a.auditor },
          makeBadge(a.verdict || "-", statusVariant(a.verdict)),
          makeBadge(a.status || "-", statusVariant(a.status)),
          fmtNum(a.bond) + " " + denom,
          fmtNum(a.appeal_deadline_height)
        ];
      }), "No assurance attestations");

      // Security & Audits
      renderPosture(postureResp);
      var scopes = scopesResp.scopes || [];
      renderTable("tbl-scopes", ["Scope ID", "Service", "Title", "Owner", "Authorized Targets", "Out of Scope", "Rules Digest", "Max Bounty", "Status"], scopes.map(function(sc) {
        return [
          { mono: true, text: sc.scope_id || "-" },
          { mono: true, text: sc.service_id || "-" },
          sc.title || "-",
          { mono: true, text: shortHash(sc.owner, 16), title: sc.owner },
          (sc.authorized_targets || []).join(", ") || "-",
          (sc.out_of_scope || []).join(", ") || "-",
          { mono: true, text: shortHash(sc.rules_digest, 18), title: sc.rules_digest },
          fmtNum(sc.max_bounty_u0aig) + " " + denom,
          makeBadge(sc.status || "-", statusVariant(sc.status))
        ];
      }), "No authorized security scopes");

      state.findings = findingsResp.findings || [];
      renderFindings();

      renderMultisig(results[18] || {}, results[19] || {}, results[20], denom);
      renderStaking(results[21] || {}, results[22] || {}, results[23] || {}, denom);
      renderPolicies(results[25] || {});

  function renderPolicies(resp) {
    var policies = (resp && resp.policies) || [];
    var summary = document.getElementById("policies-summary");
    if (summary) {
      var active = policies.filter(function(p) { return !!p.enabled; }).length;
      summary.textContent = policies.length + (policies.length === 1 ? " policy" : " policies") + " (" + active + " enabled)";
    }
    renderTable("tbl-policies", ["ID", "Name", "Service", "Rules", "Updated By", "Height", "Status"], policies.map(function(p) {
      var rules = [];
      if (p.require_passed_attestation) rules.push("requires passed attestation");
      if (p.block_on_critical_cvd) rules.push("blocks on open critical CVD");
      if (p.block_on_high_cvd) rules.push("blocks on open high CVD");
      if (p.max_open_findings > 0) rules.push("max open findings " + fmtNum(p.max_open_findings));
      return [
        { mono: true, text: p.policy_id || "-" },
        p.name || "-",
        { mono: true, text: p.service_id === "*" ? "* (all services)" : (p.service_id || "-") },
        rules.join("; ") || "no blocking rules",
        { mono: true, text: shortHash(p.updated_by, 16), title: p.updated_by },
        fmtNum(p.updated_height),
        makeBadge(p.enabled ? "enabled" : "disabled", p.enabled ? "green" : "amber")
      ];
    }), "No compliance policies");
  }

  function renderPosture(posture) {
    posture = posture || {};
    var denom = state.denom || "u0aig";
    renderKV("posture-kv", [
      ["Active Scopes", fmtNum(posture.active_scopes)],
      ["Total Findings", fmtNum(posture.total_findings)],
      ["Open Critical", fmtNum(posture.open_critical)],
      ["Open High", fmtNum(posture.open_high)],
      ["Total Bounties Paid", fmtNum(posture.total_bounties_paid_u0aig) + " " + denom]
    ]);
    var box = document.getElementById("gate-pills");
    clearNode(box);
    var gates = posture.service_gates || [];
    if (gates.length === 0) {
      box.appendChild(el("span", "empty", "No registered services"));
      return;
    }
    gates.forEach(function(g) {
      var blocked = String(g.status || "").toLowerCase() === "blocked";
      var label = (g.service_id || "-") + ": " + (blocked ? "BLOCKED" : "CLEAR");
      var ids = g.blocking_findings || [];
      if (blocked && ids.length) label += " (" + ids.join(", ") + ")";
      var pill = makeBadge(label, blocked ? "red" : "green");
      pill.title = blocked ? "Release activation blocked by unresolved critical findings" : "No unresolved critical findings";
      box.appendChild(pill);
    });
  }

  function renderFindings() {
    var denom = state.denom || "u0aig";
    var findings = (state.findings || []).filter(function(f) {
      if (state.findingSeverity && String(f.severity || "").toLowerCase() !== state.findingSeverity) return false;
      if (state.findingStatus && String(f.status || "").toLowerCase() !== state.findingStatus) return false;
      return true;
    });
      renderTable("tbl-findings", ["Finding ID", "Scope", "Severity", "Title", "CWE", "CVE", "Report Digest", "Status", "Patch Release", "Bounty Paid", "Researcher"], findings.map(function(f) {
        return [
          { mono: true, text: f.finding_id || "-" },
          { mono: true, text: f.scope_id || "-" },
          makeBadge(f.severity || "-", severityVariant(f.severity)),
          f.title || "-",
          f.cwe || "-",
          f.cve || "-",
          { mono: true, text: shortHash(f.report_digest, 18), title: f.report_digest },
          makeBadge(f.status || "-", findingStatusVariant(f.status)),
          { mono: true, text: f.patch_release_version || "-" },
          fmtNum(f.bounty_paid_u0aig) + " " + denom,
          { mono: true, text: shortHash(f.researcher, 16), title: f.researcher }
        ];
      }), "No CVD findings");
  }

      // Snapshots & Metrics
      var snaps = snapsResp.snapshots || [];
      renderTable("tbl-snapshots", ["Height", "Block Hash", "State Root", "Snapshot Hash", "Signer", "Timestamp"], snaps.map(function(s) {
        return [
          fmtNum(s.height),
          { mono: true, text: shortHash(s.block_hash, 14), title: s.block_hash },
          { mono: true, text: shortHash(s.state_root, 14), title: s.state_root },
          { mono: true, text: shortHash(s.snapshot_hash, 14), title: s.snapshot_hash },
          { mono: true, text: shortHash(s.signer_address, 14), title: s.signer_address },
          { mono: true, text: s.timestamp || "-" }
        ];
      }), "No state snapshots persisted yet");

      renderMetrics();
      renderWebhooks(results[24] || {});
      renderModulesAndInvariants(results[26] || {}, results[27] || {});
      renderFederation(results[31] || {}, results[32] || {});
    } catch (err) {
      banner.style.display = "block";
      banner.textContent = "RPC refresh error: " + (err && err.message ? err.message : String(err));
    }
  }

  async function runVerify() {
    var badge = document.getElementById("verify-badge");
    badge.className = "badge badge-blue";
    badge.textContent = "Verifying...";
    try {
      var rep = await fetchJSON("/verify");
      if (rep && rep.valid) {
        badge.className = "badge badge-green";
        badge.textContent = "VERIFIED (" + fmtNum(rep.blocks_verified) + " blks)";
      } else {
        badge.className = "badge badge-red";
        badge.textContent = "INVALID";
      }
    } catch (err) {
      badge.className = "badge badge-red";
      badge.textContent = "VERIFY ERR";
    }
  }

  var latestLightClientProofJSON = "";
  function renderFederation(chainsResp, proofsResp) {
    var chains = (chainsResp && chainsResp.chains) ? chainsResp.chains : [];
    var proofs = (proofsResp && proofsResp.proofs) ? proofsResp.proofs : [];
    var badge = document.getElementById("federation-badge");
    if (badge) {
      badge.className = "badge " + (chains.length > 0 ? "badge-green" : "badge-blue");
      badge.textContent = "Peers: " + fmtNum(chains.length) + " | Proofs: " + fmtNum(proofs.length);
    }
    renderTable("tbl-federated-chains", ["Peer Chain ID", "Validators", "Quorum / Total Power", "Latest Verified Height", "Verified Proofs", "RPC"], chains.map(function(c) {
      return [
        makeBadge(c.chain_id || "-", "blue"),
        fmtNum((c.validators || []).length),
        fmtNum(c.quorum_voting_power || 0) + " / " + fmtNum(c.total_voting_power || 0),
        fmtNum(c.latest_verified_height || 0),
        fmtNum(c.verified_proof_count || 0),
        { mono: true, text: c.rpc_url || "-" }
      ];
    }), "No federated peer chains registered yet");
    renderTable("tbl-federated-proofs", ["Source Chain", "Source Height", "Subject", "Voted / Quorum", "Verified At", "Proof ID"], proofs.map(function(p) {
      return [
        makeBadge(p.source_chain_id || "-", "green"),
        fmtNum(p.source_height || 0),
        { mono: true, text: (p.subject_type || "-") + ": " + shortHash(p.subject_id || "-", 24), title: p.subject_id },
        fmtNum(p.voted_power || 0) + " / " + fmtNum(p.quorum_power || 0),
        fmtNum(p.verified_at_height || 0),
        { mono: true, text: shortHash(p.proof_id || "-", 16), title: p.proof_id }
      ];
    }), "No cross-chain assurance proofs verified yet");
  }

  async function inspectLatestLightClientProof() {
    var pre = document.getElementById("lc-proof-pre");
    var dl = document.getElementById("btn-download-lc-proof");
    if (!pre) return;
    pre.style.display = "block";
    pre.textContent = "Fetching latest BFT light-client proof...";
    try {
      var proof = await fetchJSON("/light-client/proof");
      latestLightClientProofJSON = JSON.stringify(proof, null, 2);
      pre.textContent = latestLightClientProofJSON;
      if (dl) dl.hidden = false;
    } catch (err) {
      latestLightClientProofJSON = "";
      pre.textContent = "Unable to export proof: " + (err && err.message ? err.message : String(err));
      if (dl) dl.hidden = true;
    }
  }

  function downloadLatestLightClientProof() {
    if (!latestLightClientProofJSON) return;
    var blob = new Blob([latestLightClientProofJSON + "\n"], { type: "application/json" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "light-client-proof.json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  }

  function renderModulesAndInvariants(modsResp, invResp) {
    var mods = (modsResp && modsResp.modules) ? modsResp.modules : [];
    var inv = invResp || {};
    var checks = inv.checks || [];
    var passed = 0;
    for (var i = 0; i < checks.length; i++) {
      if (checks[i] && checks[i].passed) passed++;
    }
    var badge = document.getElementById("invariants-badge");
    if (badge) {
      var ok = !!inv.healthy;
      badge.className = "badge " + (ok ? "badge-green" : "badge-red");
      badge.textContent = ok ? ("Healthy (" + passed + "/" + checks.length + " checks)") : ("Unhealthy (" + passed + "/" + checks.length + ")");
    }
    renderKV("invariants-kv", [
      ["Invariant Status", inv.healthy ? "healthy" : "unhealthy"],
      ["Checked At Height", fmtNum(inv.checked_at_height || 0)],
      ["Modules Registered", fmtNum(mods.length)],
      ["Checks Passed", passed + " / " + checks.length]
    ]);
    renderTable("tbl-modules", ["Module", "Version", "Tx Types", "State Counts", "Description"], mods.map(function(m) {
      var counts = m.state_counts || {};
      var countParts = Object.keys(counts).sort().map(function(k) { return k + "=" + counts[k]; });
      return [
        makeBadge(m.name || "-", "blue"),
        { mono: true, text: m.version || "-" },
        { mono: true, text: (m.tx_types || []).join(", ") || "-" },
        { mono: true, text: countParts.join(", ") || "-" },
        m.description || "-"
      ];
    }), "No modules reported");
  }

  function renderWebhooks(resp) {
    var wh = resp || {};
    var targets = wh.targets || [];
    var summary = document.getElementById("webhooks-summary");
    if (summary) {
      var on = !!wh.enabled && targets.length > 0;
      summary.className = "badge " + (on ? "badge-green" : "badge-blue");
      summary.textContent = on ? ("Enabled (" + targets.length + " target" + (targets.length === 1 ? "" : "s") + ")") : "Disabled";
    }
    renderKV("webhooks-kv", [
      ["Enabled", wh.enabled ? "yes" : "no"],
      ["Delivered", fmtNum(wh.total_delivered || 0)],
      ["Failed", fmtNum(wh.total_failed || 0)],
      ["Dropped", fmtNum(wh.total_dropped || 0)]
    ]);
    renderTable("tbl-webhooks", ["ID", "Target URL", "Signing", "Subscribed Events", "Delivered", "Failed", "Dropped", "Last Status", "Last Delivery"], targets.map(function(tg) {
      var events = (tg.events && tg.events.length) ? tg.events.join(", ") : "all events";
      var last = tg.last_status ? String(tg.last_status) : (tg.last_error ? "error" : "-");
      return [
        tg.id || "-",
        { mono: true, text: tg.url || "-", title: tg.url || "" },
        makeBadge(tg.signed ? "Signed HMAC-SHA256" : "Unsigned", tg.signed ? "green" : "amber"),
        events,
        fmtNum(tg.delivered || 0),
        fmtNum(tg.failed || 0),
        fmtNum(tg.dropped || 0),
        { mono: true, text: last, title: tg.last_error || "" },
        { mono: true, text: tg.last_delivery_at || "-" }
      ];
    }), "No webhook targets configured");
  }

  function renderMultisig(accountsResp, proposalsResp, checkpoint, denom) {
    var cp = checkpoint || {};
    state.checkpointHash = cp.checkpoint_hash || "";
    var signers = "none (genesis/single-node)";
    if (cp.commit && cp.commit.votes) {
      signers = cp.commit.votes.length + " signer" + (cp.commit.votes.length === 1 ? "" : "s") + " (round " + (cp.commit.round || 0) + ")";
    }
    renderKV("checkpoint-kv", [
      ["Height", checkpoint ? fmtNum(cp.height) : "-"],
      ["Signer Epoch", checkpoint ? fmtNum(cp.signer_epoch) : "-"],
      ["Checkpoint Hash", cp.checkpoint_hash || "-"],
      ["State Root", cp.state_root || "-"],
      ["Validator Set Hash", cp.validator_set_hash || "-"],
      ["BFT Commit Signers", checkpoint ? signers : "-"],
      ["Node Signer", cp.node_signer || "-"]
    ]);

    var accounts = accountsResp.accounts || [];
    renderTable("tbl-multisig-accounts", ["ID", "Address", "Balance", "Threshold", "Owners"], accounts.map(function(a) {
      var owners = a.owners || [];
      return [
        { mono: true, text: a.multisig_id || "-" },
        { mono: true, text: a.address || "-", title: a.address },
        fmtNum(a.balance) + " " + denom,
        fmtNum(a.threshold) + " / " + owners.length,
        { mono: true, text: owners.map(function(o) { return shortHash(o, 14); }).join(", ") || "-", title: owners.join(", ") }
      ];
    }), "No multisig vaults");

    var thresholds = {};
    accounts.forEach(function(a) { thresholds[a.multisig_id] = a.threshold; });
    var proposals = proposalsResp.proposals || [];
    renderTable("tbl-multisig-proposals", ["ID", "Vault", "Recipient", "Amount", "Approvals", "Status"], proposals.map(function(pr) {
      var approvals = (pr.approvals || []).length;
      var need = thresholds[pr.multisig_id];
      return [
        { mono: true, text: pr.proposal_id || "-" },
        { mono: true, text: pr.multisig_id || "-" },
        { mono: true, text: shortHash(pr.recipient, 16), title: pr.recipient },
        fmtNum(pr.amount) + " " + denom,
        approvals + " / " + (need === undefined ? "?" : need),
        makeBadge(pr.status || "-", pr.status === "executed" ? "green" : statusVariant(pr.status))
      ];
    }), "No multisig spend proposals");
  }

  function renderStaking(delegationsResp, unbondingResp, rewardsResp, denom) {
    var delegations = (delegationsResp && delegationsResp.delegations) || [];
    renderTable("tbl-staking-delegations", ["Delegator", "Validator", "Amount", "Created", "Updated"], delegations.map(function(d) {
      return [
        { mono: true, text: shortHash(d.delegator, 16), title: d.delegator },
        { mono: true, text: d.validator || "-" },
        fmtNum(d.amount) + " " + denom,
        fmtNum(d.created_height),
        fmtNum(d.updated_height)
      ];
    }), "No active delegations");

    var unbonding = (unbondingResp && unbondingResp.unbonding) || [];
    renderTable("tbl-staking-unbonding", ["Delegator", "Validator", "Amount", "Created", "Completion"], unbonding.map(function(e) {
      return [
        { mono: true, text: shortHash(e.delegator, 16), title: e.delegator },
        { mono: true, text: e.validator || "-" },
        fmtNum(e.amount) + " " + denom,
        fmtNum(e.creation_height),
        fmtNum(e.completion_height)
      ];
    }), "No unbonding entries");

    var rewards = (rewardsResp && rewardsResp.rewards) || [];
    var summary = document.getElementById("staking-rewards-summary");
    if (summary) summary.textContent = "Total accrued: " + fmtNum((rewardsResp && rewardsResp.total_accrued) || 0) + " " + denom;
    renderTable("tbl-staking-rewards", ["Address", "Amount"], rewards.map(function(rw) {
      return [
        { mono: true, text: shortHash(rw.address, 16), title: rw.address },
        fmtNum(rw.amount) + " " + denom
      ];
    }), "No claimable staking rewards");
  }

  // Tab switching
  document.querySelectorAll(".tab-btn").forEach(function(btn) {
    btn.addEventListener("click", function() {
      var target = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab-btn").forEach(function(b) { b.classList.remove("active"); });
      document.querySelectorAll(".tab-panel").forEach(function(p) { p.classList.remove("active"); });
      btn.classList.add("active");
      var panel = document.getElementById("tab-" + target);
      if (panel) panel.classList.add("active");
    });
  });

  document.getElementById("btn-refresh").addEventListener("click", refreshAll);
  document.getElementById("btn-verify").addEventListener("click", runVerify);
  var btnExportLC = document.getElementById("btn-export-lc-proof");
  if (btnExportLC) btnExportLC.addEventListener("click", inspectLatestLightClientProof);
  var btnDownloadLC = document.getElementById("btn-download-lc-proof");
  if (btnDownloadLC) btnDownloadLC.addEventListener("click", downloadLatestLightClientProof);

  document.getElementById("btn-auto").addEventListener("click", function(e) {
    state.autoRefresh = !state.autoRefresh;
    e.target.textContent = state.autoRefresh ? "Auto-Refresh: ON (3s)" : "Auto-Refresh: OFF";
    e.target.classList.toggle("active", state.autoRefresh);
  });

  document.getElementById("btn-copy-root").addEventListener("click", function(e) {
    if (!state.fullStateRoot || !navigator.clipboard) return;
    navigator.clipboard.writeText(state.fullStateRoot).then(function() {
      e.target.textContent = "Copied";
      setTimeout(function() { e.target.textContent = "Copy"; }, 1200);
    }).catch(function() {});
  });

  document.getElementById("btn-tx-filter").addEventListener("click", function() {
    state.txAddr = (document.getElementById("tx-filter-addr").value || "").trim();
    state.txType = (document.getElementById("tx-filter-type").value || "").trim();
    refreshAll();
  });

  document.getElementById("btn-tx-clear").addEventListener("click", function() {
    document.getElementById("tx-filter-addr").value = "";
    document.getElementById("tx-filter-type").value = "";
    state.txAddr = "";
    state.txType = "";
    refreshAll();
  });

  function renderKeyRotations(resp) {
    var rotations = (resp && Array.isArray(resp.rotations)) ? resp.rotations : [];
    var badge = document.getElementById("key-rotations-badge");
    if (badge) {
      badge.textContent = "Rotations: " + fmtNum(rotations.length);
      badge.className = "badge " + (rotations.length > 0 ? "badge-green" : "badge-blue");
    }
    var rows = rotations.slice(-25).reverse().map(function(r) {
      return [
        fmtNum(r.height),
        shortHash(r.validator, 18),
        shortHash(r.old_pub_key, 16),
        shortHash(r.new_pub_key, 16),
        shortHash(r.tx_hash, 16),
        r.reason || "-"
      ];
    });
    renderTable("tbl-key-rotations", ["Height", "Validator", "Old PubKey", "New PubKey", "Tx Hash", "Reason"], rows);
  }

  function renderUpgradePlan(up) {
    var badge = document.getElementById("upgrade-plan-badge");
    if (!up) {
      if (badge) {
        badge.textContent = "Unavailable";
        badge.className = "badge";
      }
      renderKV("upgrade-plan-kv", [["Status", "No upgrade plan data"]]);
      renderTable("tbl-upgrade-history", ["Name", "Target", "Height", "Status"], []);
      return;
    }
    var active = up.active_plan;
    if (!active) {
      if (badge) {
        badge.textContent = "No upgrade scheduled";
        badge.className = "badge badge-green";
      }
      renderKV("upgrade-plan-kv", [
        ["Status", "No upgrade scheduled"],
        ["Current Height", fmtNum(up.current_height)],
        ["Current Version", up.current_version || "-"],
        ["History Count", fmtNum((up.history || []).length)]
      ]);
    } else {
      if (badge) {
        if (up.halt_required) {
          badge.textContent = "HALT REQUIRED: " + active.target_version + " @ #" + fmtNum(active.upgrade_height);
          badge.className = "badge badge-red";
        } else {
          badge.textContent = "Scheduled: " + active.target_version + " @ #" + fmtNum(active.upgrade_height) + " (" + fmtNum(up.blocks_remaining) + " left)";
          badge.className = "badge badge-amber";
        }
      }
      renderKV("upgrade-plan-kv", [
        ["Plan Name", active.name || "-"],
        ["Target Version", active.target_version || "-"],
        ["Upgrade Height", fmtNum(active.upgrade_height)],
        ["Blocks Remaining", fmtNum(up.blocks_remaining)],
        ["Halt Required", up.halt_required ? "YES" : "No"],
        ["Current Version", up.current_version || "-"]
      ]);
    }
    var hist = (up.history || []).slice(-10).reverse().map(function(h) {
      return [h.name || "-", h.target_version || "-", fmtNum(h.upgrade_height), h.status || "-"];
    });
    renderTable("tbl-upgrade-history", ["Name", "Target", "Height", "Status"], hist);
  }

  function renderFeeMarket(fees, denom) {
    var badge = document.getElementById("fee-market-badge");
    if (!fees) {
      if (badge) {
        badge.textContent = "Unavailable";
        badge.className = "badge";
      }
      renderKV("fee-market-kv", [["Status", "No fee market data"]]);
      return;
    }
    var d = fees.base_denom || denom || "u0aig";
    if (badge) {
      badge.textContent = "Base: " + fmtNum(fees.current_base_fee) + " " + d + " | Tip: " + fmtNum(fees.suggested_priority_fee) + " | Burned: " + fmtNum(fees.burned_fees);
      badge.className = "badge badge-blue";
    }
    renderKV("fee-market-kv", [
      ["Current Base Fee", fmtNum(fees.current_base_fee) + " " + d],
      ["Min Base Fee", fmtNum(fees.min_base_fee) + " " + d],
      ["Suggested Priority Fee", fmtNum(fees.suggested_priority_fee) + " " + d],
      ["Burned Fees", fmtNum(fees.burned_fees) + " " + d],
      ["Mempool Size", fmtNum(fees.mempool_size)],
      ["Burn / Tip Split", fmtNum(fees.burn_bps) + " / " + fmtNum(fees.proposer_tip_bps) + " bps"]
    ]);
  }

  function lookupTxReceipt(rawHash) {
    var hash = String(rawHash || "").trim();
    var badge = document.getElementById("receipt-badge");
    if (!hash) {
      if (badge) {
        badge.textContent = "Enter hash";
        badge.className = "badge badge-amber";
      }
      return;
    }
    if (badge) {
      badge.textContent = "Loading...";
      badge.className = "badge badge-blue";
    }
    fetch("/txs/" + encodeURIComponent(hash) + "/receipt")
      .then(function(r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(function(rc) {
        var d = state.denom || "u0aig";
        if (badge) {
          badge.textContent = (rc.status || "ok").toUpperCase() + " @ #" + fmtNum(rc.block_height);
          badge.className = "badge badge-green";
        }
        var proof = rc.merkle_proof || {};
        renderKV("receipt-summary", [
          ["Tx Hash", rc.tx_hash || "-"],
          ["Status", rc.status || "-"],
          ["Block Height", "#" + fmtNum(rc.block_height) + " (index " + fmtNum(rc.tx_index) + ")"],
          ["Type / From", (rc.type || "-") + " / " + shortHash(rc.from, 18)],
          ["Fee / Priority Fee", fmtNum(rc.fee) + " / " + fmtNum(rc.priority_fee) + " " + d],
          ["Burned / Validator Tip", fmtNum(rc.burned_fee) + " / " + fmtNum(rc.validator_tip) + " " + d],
          ["Merkle Proof Root", proof.tx_merkle_root || "-"]
        ]);
        var evs = rc.events || [];
        renderTable("tbl-receipt-events", ["Event Type", "Attributes"], evs.map(function(ev) {
          var attrs = ev.attributes || {};
          var keys = Object.keys(attrs).sort();
          var summary = keys.map(function(k) { return k + "=" + attrs[k]; }).join(", ");
          return [
            makeBadge(ev.type || "-", "blue"),
            { mono: true, text: summary || "-" }
          ];
        }), "No events recorded");
      })
      .catch(function(err) {
        if (badge) {
          badge.textContent = "Not found";
          badge.className = "badge badge-red";
        }
        renderKV("receipt-summary", [["Error", "Receipt lookup failed: " + (err && err.message ? err.message : String(err))]]);
        renderTable("tbl-receipt-events", ["Event Type", "Attributes"], [], "No receipt loaded");
      });
  }

  document.getElementById("btn-receipt-lookup").addEventListener("click", function() {
    var input = document.getElementById("receipt-hash-input");
    lookupTxReceipt(input ? input.value : "");
  });

  document.getElementById("metrics-filter").addEventListener("input", renderMetrics);

  document.getElementById("btn-copy-checkpoint").addEventListener("click", function(e) {
    if (!state.checkpointHash || !navigator.clipboard) return;
    navigator.clipboard.writeText(state.checkpointHash).then(function() {
      e.target.textContent = "Copied";
      setTimeout(function() { e.target.textContent = "Copy Hash"; }, 1200);
    }).catch(function() {});
  });

  document.getElementById("finding-filter-severity").addEventListener("change", function(e) {
    state.findingSeverity = e.target.value || "";
    renderFindings();
  });

  document.getElementById("finding-filter-status").addEventListener("change", function(e) {
    state.findingStatus = e.target.value || "";
    renderFindings();
  });

  function setSSEBadge(text, variant) {
    var badge = document.getElementById("sse-badge");
    if (!badge) return;
    badge.textContent = text;
    badge.className = "badge" + (variant ? " badge-" + variant : "");
  }

  function renderBlockDiffs() {
    var badge = document.getElementById("block-diff-badge");
    if (badge) {
      if (state.blockDiffs.length > 0) {
        badge.textContent = "Tip #" + fmtNum(state.blockDiffs[0].height);
        badge.className = "badge badge-green";
      } else {
        badge.textContent = "Awaiting blocks";
        badge.className = "badge";
      }
    }
    renderTable("tbl-block-diff", ["Height", "Delta", "Txs", "State Root Transition", "Timestamp"], state.blockDiffs.map(function(d) {
      var transition = shortHash(d.prev_state_root || "-", 12) + " -> " + shortHash(d.state_root || "-", 12);
      return [
        fmtNum(d.height),
        makeBadge("+" + fmtNum(d.delta), "blue"),
        fmtNum(d.tx_count),
        { mono: true, text: transition, title: (d.prev_state_root || "-") + " -> " + (d.state_root || "-") },
        { mono: true, text: d.timestamp || "-" }
      ];
    }), "No block transitions observed yet");
  }

  function recordLiveBlockDiff(evData) {
    if (!evData || typeof evData !== "object") return;
    var h = Number(evData.height || 0);
    var prevH = state.blockDiffs.length > 0 ? Number(state.blockDiffs[0].height || 0) : Math.max(0, h - 1);
    var delta = h > prevH ? (h - prevH) : 1;
    var prevRoot = evData.prev_state_root || (state.blockDiffs.length > 0 ? state.blockDiffs[0].state_root : "-");
    var nextDiff = {
      height: h,
      delta: delta,
      tx_count: Number(evData.tx_count || 0),
      prev_state_root: prevRoot,
      state_root: evData.state_root || "-",
      timestamp: evData.timestamp || new Date().toISOString()
    };
    state.blockDiffs = [nextDiff].concat(state.blockDiffs.filter(function(item) { return item.height !== h; })).slice(0, 10);
    renderBlockDiffs();
  }

  function connectLiveStream() {
    if (typeof EventSource === "undefined") {
      setSSEBadge("Offline", "red");
      return;
    }
    var pending = null;
    var source = null;
    var reconnectTimer = null;
    var attempt = 0;
    var maxBackoffMs = 15000;
    var baseBackoffMs = 1000;
    var maxOfflineAttempts = 10;

    function scheduleRefresh() {
      if (pending) return;
      pending = setTimeout(function() {
        pending = null;
        refreshAll();
      }, 150);
    }

    function scheduleReconnect() {
      if (reconnectTimer) return;
      attempt += 1;
      if (attempt > maxOfflineAttempts) {
        setSSEBadge("Offline", "red");
        return;
      }
      var delayMs = Math.min(maxBackoffMs, baseBackoffMs * Math.pow(2, attempt - 1));
      setSSEBadge("Reconnecting (attempt " + attempt + ")...", "amber");
      reconnectTimer = setTimeout(function() {
        reconnectTimer = null;
        openStream();
      }, delayMs);
    }

    function openStream() {
      if (source) {
        try { source.close(); } catch (_) {}
        source = null;
      }
      try {
        source = new EventSource("/events");
        source.addEventListener("connected", function() {
          attempt = 0;
          setSSEBadge("Live", "green");
        });
        source.addEventListener("block_committed", function(ev) {
          try {
            recordLiveBlockDiff(JSON.parse(ev.data));
          } catch (_) {}
          scheduleRefresh();
        });
        source.addEventListener("tx_accepted", scheduleRefresh);
        source.onopen = function() {
          attempt = 0;
          setSSEBadge("Live", "green");
        };
        source.onerror = function() {
          if (source) {
            try { source.close(); } catch (_) {}
            source = null;
          }
          scheduleReconnect();
        };
      } catch (err) {
        setSSEBadge("Offline", "red");
      }
    }

    openStream();
  }

  function makeProofButton(hash) {
    var btn = el("button", "proof-btn", "Verify Proof");
    btn.type = "button";
    btn.disabled = !hash;
    btn.addEventListener("click", function() { verifyTxProof(hash); });
    return btn;
  }

  function proofHexToBytes(h) {
    var s = String(h || "").trim();
    if (s.length === 0 || s.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(s)) return null;
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  }

  function proofBytesToHex(buf) {
    var bytes = new Uint8Array(buf);
    var out = "";
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
    return out;
  }

  function proofSHA256(bytes) {
    return crypto.subtle.digest("SHA-256", bytes).then(function(d) { return new Uint8Array(d); });
  }

  function proofConcat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  function proofEqual(a, b) {
    if (a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  // Recomputes the Merkle root exactly like Go ComputeMerkleRoot / VerifyMerkleProof.
  function recomputeMerkleRoot(proof) {
    var count = Number(proof.tx_count);
    var index = Number(proof.tx_index);
    var steps = proof.steps || [];
    if (!Number.isInteger(count) || !Number.isInteger(index) || count <= 0 || index < 0 || index >= count) {
      return Promise.resolve({ ok: false, reason: "invalid tx_index/tx_count" });
    }
    var leafHex = proofHexToBytes(proof.tx_hash);
    var leafPromise = (leafHex && leafHex.length === 32)
      ? Promise.resolve(leafHex)
      : proofSHA256(new TextEncoder().encode(String(proof.tx_hash || "")));
    return leafPromise.then(function(leaf) {
      var cur = leaf;
      var pos = index;
      var width = count;
      var stepIdx = 0;
      var trace = [];
      function next() {
        if (width <= 1) {
          if (stepIdx !== steps.length) return { ok: false, reason: "unexpected extra proof steps", root: proofBytesToHex(cur), trace: trace };
          var root = proofBytesToHex(cur);
          var ok = root === String(proof.tx_merkle_root || "").toLowerCase();
          return { ok: ok, reason: ok ? "" : "recomputed root does not match tx_merkle_root", root: root, trace: trace };
        }
        if (stepIdx >= steps.length) return { ok: false, reason: "proof is missing step " + stepIdx, root: proofBytesToHex(cur), trace: trace };
        var step = steps[stepIdx] || {};
        stepIdx++;
        var sib = proofHexToBytes(step.hash);
        if (!sib || sib.length !== 32) return { ok: false, reason: "step " + (stepIdx - 1) + " hash is not 32-byte hex", trace: trace };
        var side = String(step.side || "").trim().toLowerCase();
        var combined;
        if (pos % 2 === 0) {
          if (side !== "right") return { ok: false, reason: "step " + (stepIdx - 1) + " side inconsistent with index", trace: trace };
          if (pos + 1 >= width && !proofEqual(sib, cur)) return { ok: false, reason: "duplicated odd leaf mismatch", trace: trace };
          combined = proofConcat(cur, sib);
        } else {
          if (side !== "left") return { ok: false, reason: "step " + (stepIdx - 1) + " side inconsistent with index", trace: trace };
          combined = proofConcat(sib, cur);
        }
        trace.push({ level: stepIdx - 1, side: side, sibling: proofBytesToHex(sib) });
        return proofSHA256(combined).then(function(parent) {
          cur = parent;
          pos = Math.floor(pos / 2);
          width = Math.floor((width + 1) / 2);
          return next();
        });
      }
      return next();
    });
  }

  function renderProofPanel(bundle, result, badgeText, variant, validators) {
    var panel = document.getElementById("proof-panel");
    panel.hidden = false;
    var badge = document.getElementById("proof-badge");
    badge.className = "badge" + (variant ? " badge-" + variant : "");
    badge.textContent = badgeText;
    var proof = (bundle && bundle.proof) || {};
    var header = (bundle && bundle.header) || {};
    var summary = document.getElementById("proof-summary");
    clearNode(summary);
    var headerRootOk = String(header.tx_root || "").toLowerCase() === String(proof.tx_merkle_root || "").toLowerCase();
    [
      ["Tx Hash", proof.tx_hash || "-"],
      ["Block Height", fmtNum(proof.block_height)],
      ["Tx Index", fmtNum(proof.tx_index) + " of " + fmtNum(proof.tx_count)],
      ["Block Hash", proof.block_hash || "-"],
      ["Merkle Root (header)", proof.tx_merkle_root || "-"],
      ["Merkle Root (recomputed)", (result && result.root) || "-"],
      ["Header tx_root matches", headerRootOk ? "yes" : "no"],
      ["Detail", (result && result.reason) || "Merkle path recomputed in browser with WebCrypto SHA-256"]
    ].forEach(function(pair) {
      var item = el("div", "kv-item");
      item.appendChild(el("div", "kv-k", pair[0]));
      item.appendChild(el("div", "kv-v mono", pair[1]));
      summary.appendChild(item);
    });
    var list = document.getElementById("proof-steps");
    clearNode(list);
    var steps = proof.steps || [];
    if (steps.length === 0) {
      list.appendChild(el("li", "", "Single-transaction block: the leaf hash is the Merkle root (no siblings)."));
    }
    steps.forEach(function(st) {
      list.appendChild(el("li", "", "sibling on " + String(st.side || "?") + ": " + String(st.hash || "-")));
    });
    var commitEl = document.getElementById("proof-commit");
    var commit = bundle && bundle.commit;
    if (!commit) {
      commitEl.textContent = "BFT commit: none attached to this block.";
      return;
    }
    var votes = commit.votes || [];
    var power = {};
    (validators || []).forEach(function(v) { power[v.address] = Number(v.voting_power) || 0; });
    var signed = 0;
    var names = votes.map(function(v) {
      signed += power[v.validator] || 0;
      return shortHash(v.validator, 14);
    });
    var commitOk = String(commit.block_hash || "").toLowerCase() === String(proof.block_hash || "").toLowerCase() && Number(commit.height) === Number(proof.block_height);
    commitEl.textContent = "BFT commit: " + votes.length + " precommit signer(s) [" + names.join(", ") + "]"
      + " | signed voting power " + fmtNum(signed) + " / quorum " + fmtNum(bundle.quorum_voting_power)
      + " | round " + fmtNum(commit.round)
      + " | commit binds to proof block: " + (commitOk ? "yes" : "no")
      + " | node verified: " + (bundle.verified ? "yes" : "no");
  }

  function verifyTxProof(hash) {
    var panel = document.getElementById("proof-panel");
    panel.hidden = false;
    var badge = document.getElementById("proof-badge");
    badge.className = "badge badge-blue";
    badge.textContent = "Verifying...";
    Promise.all([
      fetch("/proof/tx?hash=" + encodeURIComponent(hash)).then(function(r) {
        if (!r.ok) throw new Error("GET /proof/tx returned HTTP " + r.status);
        return r.json();
      }),
      fetch("/validators").then(function(r) { return r.ok ? r.json() : { validators: [] }; }).catch(function() { return { validators: [] }; })
    ]).then(function(res) {
      var bundle = res[0];
      var validators = (res[1] && res[1].validators) || [];
      if (!window.crypto || !window.crypto.subtle || typeof TextEncoder === "undefined") {
        renderProofPanel(bundle, { reason: "WebCrypto (crypto.subtle) is unavailable in this insecure context; open the explorer via http://127.0.0.1 or https to verify in-browser." }, "Not verified (no WebCrypto)", "amber", validators);
        return null;
      }
      return recomputeMerkleRoot(bundle.proof || {}).then(function(result) {
        var header = bundle.header || {};
        var headerOk = String(header.tx_root || "").toLowerCase() === String((bundle.proof || {}).tx_merkle_root || "").toLowerCase();
        var ok = result.ok && headerOk;
        if (result.ok && !headerOk) result.reason = "header tx_root does not match proof tx_merkle_root";
        renderProofPanel(bundle, result, ok ? "Verified" : "Failed", ok ? "green" : "red", validators);
      });
    }).catch(function(err) {
      badge.className = "badge badge-red";
      badge.textContent = "Failed";
      var summary = document.getElementById("proof-summary");
      clearNode(summary);
      summary.appendChild(el("div", "kv-v", "Proof lookup error: " + (err && err.message ? err.message : String(err))));
      clearNode(document.getElementById("proof-steps"));
      document.getElementById("proof-commit").textContent = "";
    });
  }

  refreshAll();
  connectLiveStream();
  state.timer = setInterval(function() {
    if (state.autoRefresh) refreshAll();
  }, 3000);
})();
</script>
</body>
</html>
`
