"""Live HTTP JSON-RPC bridge for querying a running 0aid appchain node."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class ChainRPCError(RuntimeError):
    """Raised when a 0aid HTTP JSON-RPC call fails or returns an error status."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ChainRPCClient:
    """Pure-stdlib HTTP JSON client for a running 0aid node."""

    def __init__(self, base_url: str = "http://127.0.0.1:26657", timeout: float = 10.0) -> None:
        cleaned = base_url.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError(f"base_url must start with http:// or https://, got {base_url!r}")
        self.base_url = cleaned
        self.timeout = timeout

    def _get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if params:
            filtered = {k: v for k, v in params.items() if v}
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered)}"
        req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace").strip()
            raise ChainRPCError(f"GET {path} failed ({exc.code}): {detail}", status_code=exc.code) from exc
        except urllib.error.URLError as exc:
            raise ChainRPCError(f"GET {path} network error: {exc.reason}") from exc
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ChainRPCError(f"GET {path} returned invalid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ChainRPCError(f"GET {path} expected JSON object, got {type(parsed).__name__}")
        return parsed

    def health(self) -> dict[str, Any]:
        return self._get("/health")

    def status(self) -> dict[str, Any]:
        return self._get("/status")

    def params(self) -> dict[str, Any]:
        return self._get("/params")

    def consensus(self) -> dict[str, Any]:
        return self._get("/consensus")

    def validators(self) -> dict[str, Any]:
        return self._get("/validators")

    def proposals(self) -> dict[str, Any]:
        return self._get("/gov/proposals")

    def signers(self) -> dict[str, Any]:
        return self._get("/gov/signers")

    def services(self, service_id: str | None = None) -> dict[str, Any]:
        return self._get("/registry/services", {"id": service_id} if service_id else None)

    def releases(self, service_id: str | None = None) -> dict[str, Any]:
        return self._get("/registry/releases", {"service_id": service_id} if service_id else None)

    def attestations(self) -> dict[str, Any]:
        return self._get("/attestations")

    def verify(self) -> dict[str, Any]:
        return self._get("/verify")

    def metrics(self) -> str:
        url = f"{self.base_url}/metrics"
        req = urllib.request.Request(url, method="GET", headers={"Accept": "text/plain"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace").strip()
            raise ChainRPCError(f"GET /metrics failed ({exc.code}): {detail}", status_code=exc.code) from exc
        except urllib.error.URLError as exc:
            raise ChainRPCError(f"GET /metrics network error: {exc.reason}") from exc

    def snapshots(self) -> dict[str, Any]:
        return self._get("/snapshots")

    def snapshot(self, height: int | None = None) -> dict[str, Any]:
        return self._get("/snapshot", {"height": str(height)} if height is not None else None)

    def snapshot_latest(self) -> dict[str, Any]:
        """Fetch the self-contained latest state snapshot bundle (GET /snapshot/latest)."""
        return self._get("/snapshot/latest")

    def p2p_peers(self) -> dict[str, Any]:
        """Fetch the node's P2P peer book (GET /p2p/peers)."""
        return self._get("/p2p/peers")

    def index_txs(
        self,
        address: str | None = None,
        tx_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        params = {"limit": str(limit), "offset": str(offset)}
        if address:
            params["address"] = address
        if tx_type:
            params["type"] = tx_type
        return self._get("/indexer/txs", params)

    def index_attestations(
        self,
        service_id: str | None = None,
        artifact_digest: str | None = None,
        auditor: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        params = {
            "service_id": service_id or "",
            "artifact_digest": artifact_digest or "",
            "auditor": auditor or "",
            "status": status or "",
        }
        return self._get("/indexer/attestations", params)

    def index_proposals(
        self,
        status: str | None = None,
        action: str | None = None,
        proposer: str | None = None,
    ) -> dict[str, Any]:
        params = {
            "status": status or "",
            "action": action or "",
            "proposer": proposer or "",
        }
        return self._get("/indexer/proposals", params)

    def get_security_scopes(
        self,
        service_id: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """List authorized security-testing scopes, optionally filtered by service or status."""
        return self._get("/security/scopes", {"service_id": service_id or "", "status": status or ""})

    def get_security_findings(
        self,
        scope_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """List hash-only CVD findings, optionally filtered by scope, severity, or status."""
        return self._get(
            "/security/findings",
            {"scope_id": scope_id or "", "severity": severity or "", "status": status or ""},
        )

    def get_security_posture(self) -> dict[str, Any]:
        """Return the aggregate security posture and per-service release gates."""
        return self._get("/security/posture")

    def get_tx_proof(self, tx_hash: str) -> dict[str, Any]:
        """Fetch the Merkle inclusion proof bundle for a committed transaction hash."""
        cleaned = (tx_hash or "").strip()
        if not cleaned:
            raise ValueError("tx_hash is required")
        return self._get("/proof/tx", {"hash": cleaned})

    def get_multisig_accounts(self) -> dict[str, Any]:
        """List on-chain M-of-N multisig vaults with their live balances."""
        return self._get("/multisig/accounts")

    def get_multisig_proposals(
        self,
        multisig_id: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """List multisig spend proposals, optionally filtered by vault or status."""
        return self._get("/multisig/proposals", {"multisig_id": multisig_id or "", "status": status or ""})

    def get_latest_checkpoint(self, height: int | None = None) -> dict[str, Any]:
        """Fetch the latest portable signed checkpoint, or the checkpoint at a specific height."""
        params: dict[str, str] = {}
        if height is not None:
            if height < 0:
                raise ValueError("height must be >= 0")
            params["height"] = str(height)
        return self._get("/checkpoint/latest", params)

    def get_staking_delegations(
        self,
        delegator: str | None = None,
        validator: str | None = None,
    ) -> dict[str, Any]:
        """List active staking delegations, optionally filtered by delegator or validator."""
        return self._get("/staking/delegations", {"delegator": delegator or "", "validator": validator or ""})

    def get_staking_unbonding(self, delegator: str | None = None) -> dict[str, Any]:
        """List unbonding staking entries, optionally filtered by delegator."""
        return self._get("/staking/unbonding", {"delegator": delegator or ""})

    def get_staking_rewards(self, address: str | None = None) -> dict[str, Any]:
        """List claimable staking rewards, optionally filtered by address."""
        return self._get("/staking/rewards", {"address": address or ""})

    def get_webhooks_status(self) -> dict[str, Any]:
        """Fetch webhook alert dispatcher status (targets are redacted and never include secrets)."""
        return self._get("/webhooks/status")

    def get_policies(self) -> dict[str, Any]:
        """List on-chain assurance compliance policies, sorted by policy_id."""
        return self._get("/policies")

    def evaluate_policy(self, service_id: str) -> dict[str, Any]:
        """Evaluate enabled assurance policies against live state for a service."""
        svc = (service_id or "").strip()
        if not svc:
            raise ValueError("service_id is required")
        return self._get("/policies/evaluate", {"service_id": svc})

    def get_modules(self) -> dict[str, Any]:
        """List formal chain modules, tx types, and live state counts."""
        return self._get("/modules")

    def get_module_invariants(self) -> dict[str, Any]:
        """Fetch deterministic cross-module state invariant health report."""
        return self._get("/modules/invariants")

    def get_registry_summary(self) -> dict[str, Any]:
        """Fetch service registry summary joined with releases, attestations, CVD findings, and compliance."""
        return self._get("/registry/summary")

    def get_audit_bundle(self) -> dict[str, Any]:
        """Fetch the BFT-anchored external audit bundle for offline verification."""
        return self._get("/audit/bundle")

    def fees(self) -> dict[str, Any]:
        """Fetch dynamic fee market recommendations, mempool load, and cumulative burned fees."""
        return self._get("/fees")

    def upgrade_plan(self) -> dict[str, Any]:
        """Fetch the active governance-scheduled upgrade plan, halt status, and upgrade history."""
        return self._get("/upgrade/plan")

    def validator_key_rotations(self) -> dict[str, Any]:
        """Fetch the on-chain validator consensus key rotation audit log."""
        return self._get("/validators/key-rotations")

    def light_client_proof(
        self,
        height: int | None = None,
        tx_hash: str | None = None,
        attestation_id: str | None = None,
        service_id: str | None = None,
        policy_id: str | None = None,
    ) -> dict[str, Any]:
        """Export a portable BFT light-client assurance proof bundle."""
        params: dict[str, str] = {}
        if height is not None:
            if height < 0:
                raise ValueError("height must be >= 0")
            params["height"] = str(height)
        if tx_hash:
            params["tx_hash"] = tx_hash.strip()
        if attestation_id:
            params["attestation_id"] = attestation_id.strip()
        if service_id:
            params["service_id"] = service_id.strip()
        if policy_id:
            params["policy_id"] = policy_id.strip()
        return self._get("/light-client/proof", params)

    def federation_chains(self) -> dict[str, Any]:
        """List registered federated peer 0AI chains and their latest verified heights."""
        return self._get("/federation/chains")

    def federation_proofs(self, chain_id: str | None = None) -> dict[str, Any]:
        """List verified cross-chain BFT assurance proofs, optionally filtered by source chain_id."""
        params = {"chain_id": (chain_id or "").strip()} if chain_id else None
        return self._get("/federation/proofs", params)

    def tx_receipt(self, tx_hash: str) -> dict[str, Any]:
        """Fetch the persistent execution receipt, events, and Merkle proof for a committed transaction."""
        clean = (tx_hash or "").strip()
        if not clean:
            raise ValueError("tx_hash is required")
        return self._get(f"/txs/{urllib.parse.quote(clean, safe='')}/receipt")

    def readiness(self) -> dict[str, Any]:
        """Aggregate live chain health, governance, registry, and cryptographic verification into a readiness report."""
        st = self.status()
        pr = self.params()
        cons = self.consensus()
        sig = self.signers()
        svcs = self.services().get("services", [])
        rels = self.releases().get("releases", [])
        atts = self.attestations().get("attestations", [])
        ver = self.verify()

        active_services = [s for s in svcs if s.get("status") == "active"]
        active_releases = [r for r in rels if r.get("status") == "active"]
        finalized_atts = [a for a in atts if a.get("status") == "finalized"]
        appealed_atts = [a for a in atts if a.get("status") == "appealed"]

        ready = bool(
            ver.get("valid")
            and not pr.get("paused", False)
            and cons.get("total_voting_power", 0) > 0
        )
        report: dict[str, Any] = {
            "ready": ready,
            "chain_id": st.get("chain_id"),
            "height": st.get("height"),
            "state_root": st.get("state_root"),
            "chain_verified": bool(ver.get("valid")),
            "paused": bool(pr.get("paused", False)),
            "quorum_voting_power": cons.get("quorum_voting_power"),
            "total_voting_power": cons.get("total_voting_power"),
            "signer_epoch": sig.get("signer_epoch", 0),
            "active_services": len(active_services),
            "active_releases": len(active_releases),
            "finalized_attestations": len(finalized_atts),
            "open_appeals": len(appealed_atts),
            "treasury_balance": pr.get("treasury_balance", 0),
        }
        if st.get("version"):
            report["version"] = st.get("version")
        if st.get("commit"):
            report["commit"] = st.get("commit")
        return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m assurancectl.chain_rpc",
        description="Query a live 0aid appchain node over HTTP JSON-RPC.",
    )
    parser.add_argument("--rpc", default="http://127.0.0.1:26657", help="Live 0aid RPC base URL")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout in seconds")
    parser.add_argument("--service-id", default=None, help="Optional service_id filter")
    parser.add_argument("--address", default=None, help="Optional address filter for index-txs")
    parser.add_argument("--tx-type", default=None, help="Optional tx type filter for index-txs")
    parser.add_argument("--digest", default=None, help="Optional artifact_digest filter for index-attestations")
    parser.add_argument("--auditor", default=None, help="Optional auditor address filter for index-attestations")
    parser.add_argument("--status", default=None, help="Optional status filter for index-attestations/index-proposals")
    parser.add_argument("--action", default=None, help="Optional action type filter for index-proposals")
    parser.add_argument("--proposer", default=None, help="Optional proposer address filter for index-proposals")
    parser.add_argument("--height", type=int, default=None, help="Optional snapshot height")
    parser.add_argument("--tx-hash", default=None, help="Transaction hash for tx-receipt")
    parser.add_argument(
        "command",
        choices=[
            "health",
            "status",
            "params",
            "consensus",
            "validators",
            "proposals",
            "signers",
            "services",
            "releases",
            "attestations",
            "verify",
            "readiness",
            "metrics",
            "snapshots",
            "snapshot",
            "snapshot-latest",
            "p2p-peers",
            "fees",
            "tx-receipt",
            "upgrade-plan",
            "validator-key-rotations",
            "light-client-proof",
            "federation-chains",
            "federation-proofs",
            "index-txs",
            "index-attestations",
            "index-proposals",
        ],
    )
    args = parser.parse_args(argv)
    try:
        client = ChainRPCClient(args.rpc, timeout=args.timeout)
        if args.command == "metrics":
            print(client.metrics(), end="")
            return 0
        if args.command == "services":
            out = client.services(args.service_id)
        elif args.command == "releases":
            out = client.releases(args.service_id)
        elif args.command == "snapshot":
            out = client.snapshot(args.height)
        elif args.command == "snapshot-latest":
            out = client.snapshot_latest()
        elif args.command == "p2p-peers":
            out = client.p2p_peers()
        elif args.command == "fees":
            out = client.fees()
        elif args.command == "upgrade-plan":
            out = client.upgrade_plan()
        elif args.command == "validator-key-rotations":
            out = client.validator_key_rotations()
        elif args.command == "light-client-proof":
            out = client.light_client_proof(height=args.height, tx_hash=args.tx_hash, service_id=args.service_id)
        elif args.command == "federation-chains":
            out = client.federation_chains()
        elif args.command == "federation-proofs":
            out = client.federation_proofs()
        elif args.command == "tx-receipt":
            out = client.tx_receipt(args.tx_hash or "")
        elif args.command == "index-txs":
            out = client.index_txs(address=args.address, tx_type=args.tx_type)
        elif args.command == "index-attestations":
            out = client.index_attestations(
                service_id=args.service_id,
                artifact_digest=args.digest,
                auditor=args.auditor,
                status=args.status,
            )
        elif args.command == "index-proposals":
            out = client.index_proposals(status=args.status, action=args.action, proposer=args.proposer)
        else:
            out = getattr(client, args.command)()
    except (ChainRPCError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


SARIF_LEVELS = ("error", "warning", "note", "none")


def verify_webhook_signature(secret: str, timestamp: str, payload: bytes, signature: str) -> bool:
    """Verify an X-0AI-Signature-256 header ("sha256=<hex>") over timestamp + "." + payload."""
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    candidate = (signature or "").strip()
    if not candidate.lower().startswith("sha256="):
        return False
    mac = hmac.new(secret.encode("utf-8"), timestamp.encode("utf-8") + b"." + payload, hashlib.sha256)
    expected = "sha256=" + mac.hexdigest()
    return hmac.compare_digest(expected.encode("ascii"), candidate.lower().encode("utf-8"))


def compute_sarif_digest(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Compute the SHA-256 report digest and aggregate counts of a SARIF 2.1.0 report.

    Only counts are returned; result messages, code snippets, and locations are never included.
    """
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"parse SARIF json: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError("SARIF log must be a JSON object")
    if doc.get("version") != "2.1.0":
        raise ValueError(f"unsupported SARIF version {doc.get('version')!r} (want 2.1.0)")
    runs = doc.get("runs")
    if not isinstance(runs, list):
        raise ValueError("SARIF log is missing the runs array")
    counts = dict.fromkeys(SARIF_LEVELS, 0)
    tools: list[str] = []
    result_count = 0
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("SARIF run must be a JSON object")
        tool = run.get("tool") or {}
        driver = tool.get("driver") or {} if isinstance(tool, dict) else {}
        name = str(driver.get("name") or "").strip() if isinstance(driver, dict) else ""
        if name and name not in tools:
            tools.append(name)
        results = run.get("results") or []
        if not isinstance(results, list):
            raise ValueError("SARIF run results must be an array")
        for result in results:
            if not isinstance(result, dict):
                raise ValueError("SARIF result must be a JSON object")
            result_count += 1
            level = str(result.get("level") or "").strip().lower() or "warning"
            if level not in counts:
                raise ValueError(f"invalid SARIF result level {result.get('level')!r}")
            counts[level] += 1
    return {
        "report_digest": hashlib.sha256(raw).hexdigest(),
        "tool_name": ",".join(tools),
        "runs": len(runs),
        "result_count": result_count,
        "severity_counts": counts,
    }


def _merkle_leaf(tx_hash: str) -> bytes:
    """Mirror Go ComputeMerkleRoot leaf handling: decode 32-byte hex, else SHA-256 of the string."""
    try:
        raw = bytes.fromhex(tx_hash)
    except (ValueError, TypeError):
        return hashlib.sha256(str(tx_hash).encode("utf-8")).digest()
    if len(raw) != 32:
        return hashlib.sha256(str(tx_hash).encode("utf-8")).digest()
    return raw


def verify_merkle_proof(proof: dict[str, Any]) -> bool:
    """Verify a TxMerkleProof dict by recomputing the SHA-256 Merkle root from its sibling path.

    Matches Go chain.VerifyMerkleProof: odd trailing nodes are duplicated, sibling sides must be
    consistent with tx_index, and the recomputed root must equal tx_merkle_root.
    Accepts either the proof object itself or a bundle containing a "proof" object.
    """
    if not isinstance(proof, dict):
        return False
    if isinstance(proof.get("proof"), dict):
        proof = proof["proof"]
    try:
        tx_hash = proof["tx_hash"]
        index = proof["tx_index"]
        count = proof["tx_count"]
        root = str(proof["tx_merkle_root"]).strip().lower()
        steps = proof.get("steps") or []
    except (KeyError, TypeError):
        return False
    if not isinstance(tx_hash, str) or not isinstance(steps, list):
        return False
    if isinstance(index, bool) or isinstance(count, bool) or not isinstance(index, int) or not isinstance(count, int):
        return False
    if count <= 0 or index < 0 or index >= count or len(steps) > 64:
        return False
    try:
        if len(bytes.fromhex(root)) != 32:
            return False
    except ValueError:
        return False

    cur = _merkle_leaf(tx_hash)
    pos = index
    width = count
    step_idx = 0
    while width > 1:
        if step_idx >= len(steps):
            return False
        step = steps[step_idx]
        step_idx += 1
        if not isinstance(step, dict):
            return False
        try:
            sibling = bytes.fromhex(str(step.get("hash", "")).strip())
        except ValueError:
            return False
        if len(sibling) != 32:
            return False
        side = str(step.get("side", "")).strip().lower()
        if pos % 2 == 0:
            if side != "right":
                return False
            if pos + 1 >= width and sibling != cur:
                return False
            cur = hashlib.sha256(cur + sibling).digest()
        else:
            if side != "left":
                return False
            cur = hashlib.sha256(sibling + cur).digest()
        pos //= 2
        width = (width + 1) // 2
    if step_idx != len(steps):
        return False
    return cur.hex() == root
