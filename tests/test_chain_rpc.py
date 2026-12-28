"""Unit tests for the pure-stdlib assurancectl.chain_rpc live 0aid RPC bridge."""

from __future__ import annotations

import io
import json
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from assurancectl.chain_rpc import (
    ChainRPCClient,
    ChainRPCError,
    compute_sarif_digest,
    main,
    verify_merkle_proof,
    verify_webhook_signature,
)


class _MockZeroAIDHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        routes = {
            "/health": {"ok": True, "chain_id": "0ai-assurance-1", "height": 5},
            "/status": {"version": "v2.1.0", "commit": "abc123def456", "chain_id": "0ai-assurance-1", "height": 5, "state_root": "abc123"},
            "/params": {"paused": False, "proposal_bond": 10000000, "treasury_balance": 99000000000},
            "/consensus": {"total_voting_power": 100, "quorum_voting_power": 67},
            "/validators": {"validators": [{"id": "val-1", "voting_power": 20}]},
            "/gov/proposals": {"proposals": [{"id": 1, "status": "passed", "executed": True}]},
            "/gov/signers": {"signer_epoch": 1, "active_signers": ["signer-a", "signer-b"]},
            "/attestations": {"attestations": [{"id": "att-1", "status": "finalized", "verdict": "pass"}]},
            "/verify": {"valid": True, "blocks_verified": 6, "transactions_total": 5},
            "/snapshots": {"snapshots": [{"height": 5, "snapshot_hash": "snap5"}]},
            "/snapshot": {"height": 5, "snapshot_hash": "snap5", "chain_id": "0ai-assurance-1"},
            "/snapshot/latest": {
                "chain_id": "0ai-assurance-1",
                "genesis_hash": "genhash0",
                "height": 5,
                "block_hash": "blk5",
                "state_root": "root5",
                "timestamp": "2026-12-27T00:00:00Z",
                "snapshot": {"chain_id": "0ai-assurance-1", "height": 5, "state_root": "root5", "snapshot_hash": "snap5"},
                "validator_set": [{"id": "val-1", "voting_power": 20}],
            },
            "/p2p/peers": {
                "self": "http://127.0.0.1:26656",
                "connected_count": 2,
                "configured_peers": ["http://127.0.0.1:26666"],
                "discovered_peers": ["http://127.0.0.1:26676"],
                "peers": [
                    {
                        "node_id": "0ai1peer1",
                        "address": "0ai1peer1",
                        "p2p_url": "http://127.0.0.1:26666",
                        "chain_id": "0ai-assurance-1",
                        "height": 5,
                        "source": "configured",
                        "connected": True,
                        "last_seen": "2026-12-27T00:00:00Z",
                    },
                    {
                        "node_id": "0ai1peer2",
                        "address": "0ai1peer2",
                        "p2p_url": "http://127.0.0.1:26676",
                        "chain_id": "0ai-assurance-1",
                        "height": 5,
                        "source": "discovered",
                        "connected": True,
                        "last_seen": "2026-12-27T00:00:00Z",
                    },
                ],
            },
            "/indexer/txs": {"total": 1, "txs": [{"tx_hash": "tx1", "type": "transfer"}]},
            "/indexer/attestations": {"total": 1, "attestations": [{"id": "att-1", "status": "finalized"}]},
            "/indexer/proposals": {"total": 1, "proposals": [{"id": 1, "status": "passed"}]},
            "/security/posture": {
                "active_scopes": 1,
                "total_findings": 2,
                "open_critical": 1,
                "open_high": 1,
                "total_bounties_paid_u0aig": 0,
                "service_gates": [
                    {"service_id": "svc-1", "status": "blocked", "blocking_findings": ["cvd-1"]}
                ],
            },
        }
        if parsed.path == "/multisig/accounts":
            self._send(200, {"accounts": [{"multisig_id": "vault-1", "threshold": 2, "balance": 500}]})
            return
        if parsed.path == "/multisig/proposals":
            proposals = [
                {"proposal_id": "spend-1", "multisig_id": "vault-1", "status": "pending"},
                {"proposal_id": "spend-2", "multisig_id": "vault-1", "status": "executed"},
                {"proposal_id": "spend-3", "multisig_id": "vault-2", "status": "pending"},
            ]
            for key in ("multisig_id", "status"):
                if qs.get(key, [""])[0]:
                    proposals = [x for x in proposals if x[key] == qs[key][0]]
            self._send(200, {"proposals": proposals})
            return
        if parsed.path == "/staking/delegations":
            delegations = [
                {"delegator": "0ai1aaa", "validator": "val-1", "amount": 100},
                {"delegator": "0ai1bbb", "validator": "val-2", "amount": 200},
            ]
            if qs.get("delegator", [""])[0]:
                delegations = [d for d in delegations if d["delegator"] == qs["delegator"][0]]
            if qs.get("validator", [""])[0]:
                delegations = [d for d in delegations if d["validator"] == qs["validator"][0]]
            self._send(200, {"delegations": delegations})
            return
        if parsed.path == "/staking/unbonding":
            entries = [
                {"delegator": "0ai1aaa", "validator": "val-1", "amount": 10, "completion_height": 8},
                {"delegator": "0ai1bbb", "validator": "val-1", "amount": 20, "completion_height": 9},
            ]
            if qs.get("delegator", [""])[0]:
                entries = [e for e in entries if e["delegator"] == qs["delegator"][0]]
            self._send(200, {"unbonding": entries})
            return
        if parsed.path == "/staking/rewards":
            rewards = [
                {"address": "0ai1aaa", "amount": 7},
                {"address": "0ai1bbb", "amount": 3},
            ]
            if qs.get("address", [""])[0]:
                rewards = [r for r in rewards if r["address"] == qs["address"][0]]
            self._send(200, {"rewards": rewards, "total_accrued": sum(r["amount"] for r in rewards)})
            return
        if parsed.path == "/webhooks/status":
            self._send(
                200,
                {
                    "enabled": True,
                    "targets": [
                        {
                            "id": "ops",
                            "url": "https://hooks.example.invalid/0ai",
                            "events": ["slashing_evidence"],
                            "timeout_ms": 5000,
                            "signed": True,
                            "delivered": 4,
                            "failed": 1,
                            "dropped": 0,
                            "last_status": 200,
                        }
                    ],
                    "total_delivered": 4,
                    "total_failed": 1,
                    "total_dropped": 0,
                },
            )
            return
        if parsed.path == "/checkpoint/latest":
            height = int(qs.get("height", ["3"])[0])
            self._send(200, {"chain_id": "0ai-assurance-1", "height": height, "checkpoint_hash": f"cp{height}"})
            return
        if parsed.path == "/proof/tx":
            if qs.get("hash", [""])[0] == "tx-proof":
                self._send(200, {"proof": {"tx_hash": "tx-proof"}, "verified": True})
            else:
                self._send(404, {"error": "committed transaction not found"})
            return
        if parsed.path == "/security/scopes":
            scopes = [{"scope_id": "scope-1", "service_id": "svc-1", "status": "active"}]
            if qs.get("service_id", [""])[0] not in ("", "svc-1"):
                scopes = []
            self._send(200, {"scopes": scopes})
            return
        if parsed.path == "/security/findings":
            findings = [
                {"finding_id": "cvd-1", "scope_id": "scope-1", "severity": "critical", "status": "reported"},
                {"finding_id": "cvd-2", "scope_id": "scope-1", "severity": "high", "status": "reported"},
            ]
            for key in ("scope_id", "severity", "status"):
                if qs.get(key, [""])[0]:
                    findings = [f for f in findings if f[key] == qs[key][0]]
            self._send(200, {"findings": findings})
            return
        if parsed.path == "/metrics":
            raw = b"# HELP zeroai_chain_height Height\n# TYPE zeroai_chain_height gauge\nzeroai_chain_height 5\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if parsed.path in routes:
            self._send(200, routes[parsed.path])
            return
        if parsed.path == "/registry/services":
            if "id" in qs:
                if qs["id"][0] == "svc-1":
                    self._send(200, {"service_id": "svc-1", "status": "active"})
                else:
                    self._send(404, {"error": "not found"})
                return
            self._send(200, {"services": [{"service_id": "svc-1", "status": "active"}]})
            return
        if parsed.path == "/registry/releases":
            self._send(200, {"releases": [{"key": "svc-1@v1.0.0", "service_id": "svc-1", "status": "active"}]})
            return
        if parsed.path == "/modules":
            self._send(200, {"modules": [{"name": "bank", "version": "2.0", "tx_types": ["transfer"], "state_counts": {"accounts": 2}}]})
            return
        if parsed.path == "/modules/invariants":
            self._send(200, {"healthy": True, "checked_at_height": 7, "checks": [{"module": "bank", "name": "valid_account_addresses", "passed": True}]})
            return
        if parsed.path == "/registry/summary":
            self._send(200, {"services": [{"service_id": "svc-1", "name": "Core", "status": "active", "releases_count": 1, "latest_release": "v1.0.0", "attestations": {"total": 1, "passed": 1, "failed": 0, "appealed": 0}, "open_findings": 0, "compliant": True, "policy_violations": []}]})
            return
        if parsed.path == "/audit/bundle":
            self._send(200, {"schema_version": "2.0", "chain_id": "0ai-assurance-1", "height": 7, "bundle_hash": "abcd" * 16, "invariants": {"healthy": True, "checked_at_height": 7, "checks": []}})
            return
        if parsed.path == "/policies":
            self._send(
                200,
                {
                    "policies": [
                        {
                            "policy_id": "pol-a",
                            "name": "Baseline",
                            "service_id": "*",
                            "require_passed_attestation": False,
                            "block_on_critical_cvd": True,
                            "block_on_high_cvd": False,
                            "max_open_findings": 0,
                            "enabled": True,
                            "updated_by": "0ai1aaa",
                            "updated_height": 3,
                        }
                    ]
                },
            )
            return
        if parsed.path == "/policies/evaluate":
            svc = qs.get("service_id", [""])[0]
            if not svc:
                self._send(400, {"error": "service_id is required"})
                return
            self._send(
                200,
                {
                    "service_id": svc,
                    "compliant": svc != "svc-bad",
                    "checked_policies": ["pol-a"],
                    "violations": []
                    if svc != "svc-bad"
                    else [
                        {
                            "policy_id": "pol-a",
                            "code": "open_critical_cvd",
                            "message": "open critical finding",
                            "finding_ids": ["f-1"],
                        }
                    ],
                },
            )
            return
        if parsed.path == "/light-client/proof":
            self._send(
                200,
                {
                    "schema_version": "3.0",
                    "proof_id": "beef" * 16,
                    "chain_id": "0ai-mainnet-1",
                    "height": int(qs.get("height", ["5"])[0]),
                    "block_hash": "aa" * 32,
                    "state_root": "bb" * 32,
                    "subject_type": "block_header",
                    "subject_id": "0ai-mainnet-1:5",
                    "subject_digest": "bb" * 32,
                    "total_voting_power": 140,
                    "quorum_voting_power": 94,
                },
            )
            return
        if parsed.path == "/federation/chains":
            self._send(
                200,
                {
                    "chain_id": "0ai-assurance-1",
                    "count": 1,
                    "chains": [
                        {
                            "chain_id": "0ai-mainnet-1",
                            "latest_verified_height": 5,
                            "verified_proof_count": 2,
                        }
                    ],
                },
            )
            return
        if parsed.path == "/federation/proofs":
            cid = qs.get("chain_id", [""])[0]
            proofs = [
                {
                    "proof_id": "beef" * 16,
                    "source_chain_id": "0ai-mainnet-1",
                    "source_height": 5,
                    "subject_type": "attestation",
                    "subject_id": "att-1",
                }
            ]
            if cid and cid != "0ai-mainnet-1":
                proofs = []
            self._send(200, {"chain_id": "0ai-assurance-1", "count": len(proofs), "proofs": proofs})
            return
        if parsed.path == "/validators/key-rotations":
            self._send(
                200,
                {
                    "rotations": [
                        {
                            "validator": "0ai1val0000000000000000000000000000000001",
                            "old_pub_key": "a" * 64,
                            "new_pub_key": "b" * 64,
                            "height": 42,
                            "tx_hash": "c" * 64,
                            "reason": "scheduled quarterly HSM key rotation",
                        }
                    ]
                },
            )
            return
        if parsed.path == "/upgrade/plan":
            self._send(
                200,
                {
                    "chain_id": "0ai-test-1",
                    "current_height": 7,
                    "current_version": "v2.5.0",
                    "halt_required": False,
                    "blocks_remaining": 3,
                    "active_plan": {
                        "name": "v2.6.0-hsm-sentry",
                        "target_version": "v2.6.0",
                        "upgrade_height": 10,
                        "info": "HSM & sentry release",
                        "proposal_id": 4,
                        "scheduled_at_height": 6,
                        "status": "scheduled",
                    },
                    "history": [],
                },
            )
            return
        if parsed.path == "/fees":
            self._send(
                200,
                {
                    "chain_id": "0ai-test-1",
                    "base_denom": "u0aig",
                    "height": 5,
                    "min_base_fee": 1000,
                    "current_base_fee": 1200,
                    "suggested_priority_fee": 300,
                    "mempool_size": 2,
                    "recent_utilization": 0.6,
                    "window_blocks": 5,
                    "burn_bps": 2000,
                    "proposer_tip_bps": 8000,
                    "burned_fees": 500,
                },
            )
            return
        if parsed.path.startswith("/txs/") and parsed.path.endswith("/receipt"):
            tx_hash = parsed.path[len("/txs/") : -len("/receipt")]
            if tx_hash == "a" * 64:
                self._send(
                    200,
                    {
                        "tx_hash": tx_hash,
                        "block_height": 5,
                        "block_hash": "b" * 64,
                        "tx_index": 0,
                        "type": "transfer",
                        "from": "0ai1sender",
                        "nonce": 0,
                        "status": "ok",
                        "fee": 1000,
                        "priority_fee": 2500,
                        "burned_fee": 500,
                        "validator_tip": 2000,
                        "timestamp": "2026-12-27T00:00:00Z",
                        "events": [{"type": "tx_executed", "attributes": {"tx_hash": tx_hash}}],
                        "merkle_proof": {
                            "tx_hash": tx_hash,
                            "tx_index": 0,
                            "tx_count": 1,
                            "block_height": 5,
                            "block_hash": "b" * 64,
                            "tx_merkle_root": tx_hash,
                            "steps": [],
                        },
                    },
                )
                return
            self._send(404, {"error": "transaction receipt not found"})
            return
        self._send(404, {"error": "unknown route"})


class ChainRPCTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), _MockZeroAIDHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_client_endpoints_and_readiness(self) -> None:
        client = ChainRPCClient(self.base_url)
        self.assertTrue(client.health()["ok"])
        self.assertEqual(client.status()["height"], 5)
        self.assertFalse(client.params()["paused"])
        self.assertEqual(client.signers()["signer_epoch"], 1)
        self.assertEqual(client.services("svc-1")["service_id"], "svc-1")
        self.assertEqual(len(client.releases("svc-1")["releases"]), 1)
        self.assertTrue(client.verify()["valid"])

        report = client.readiness()
        self.assertTrue(report["ready"])
        self.assertTrue(report["chain_verified"])
        self.assertEqual(report["signer_epoch"], 1)
        self.assertEqual(report["active_services"], 1)
        self.assertEqual(report["active_releases"], 1)
        self.assertEqual(report["finalized_attestations"], 1)

    def test_client_errors(self) -> None:
        with self.assertRaises(ValueError):
            ChainRPCClient("ftp://invalid")
        client = ChainRPCClient(self.base_url)
        with self.assertRaises(ChainRPCError) as ctx:
            client.services("missing-svc")
        self.assertEqual(ctx.exception.status_code, 404)

    def test_cli_readiness_and_error_exit(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(["--rpc", self.base_url, "readiness"])
        self.assertEqual(rc, 0)
        parsed = json.loads(out.getvalue())
        self.assertTrue(parsed["ready"])

        err = io.StringIO()
        with redirect_stderr(err):
            rc_err = main(["--rpc", self.base_url, "--service-id", "missing", "services"])
        self.assertEqual(rc_err, 1)
        self.assertIn("404", err.getvalue())

    def test_metrics_snapshots_and_indexer(self) -> None:
        client = ChainRPCClient(self.base_url)
        self.assertIn("zeroai_chain_height 5", client.metrics())
        self.assertEqual(len(client.snapshots()["snapshots"]), 1)
        self.assertEqual(client.snapshot(5)["height"], 5)
        latest = client.snapshot_latest()
        self.assertEqual(latest["height"], 5)
        self.assertEqual(latest["state_root"], "root5")
        self.assertEqual(latest["snapshot"]["snapshot_hash"], "snap5")
        peers = client.p2p_peers()
        self.assertEqual(peers["connected_count"], 2)
        self.assertEqual(peers["configured_peers"], ["http://127.0.0.1:26666"])
        self.assertEqual(peers["discovered_peers"], ["http://127.0.0.1:26676"])
        self.assertEqual(len(peers["peers"]), 2)

        out_peers = io.StringIO()
        with redirect_stdout(out_peers):
            self.assertEqual(main(["--rpc", self.base_url, "p2p-peers"]), 0)
        self.assertEqual(json.loads(out_peers.getvalue())["connected_count"], 2)

        out_latest = io.StringIO()
        with redirect_stdout(out_latest):
            self.assertEqual(main(["--rpc", self.base_url, "snapshot-latest"]), 0)
        self.assertEqual(json.loads(out_latest.getvalue())["state_root"], "root5")
        self.assertEqual(client.index_txs(tx_type="transfer")["total"], 1)
        self.assertEqual(client.index_attestations(status="finalized")["total"], 1)
        self.assertEqual(client.index_proposals(status="passed")["total"], 1)

        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["--rpc", self.base_url, "metrics"]), 0)
        self.assertIn("zeroai_chain_height 5", out.getvalue())

    def test_security_registry_and_posture(self) -> None:
        client = ChainRPCClient(self.base_url)
        scopes = client.get_security_scopes(service_id="svc-1", status="active")
        self.assertEqual(scopes["scopes"][0]["scope_id"], "scope-1")
        self.assertEqual(client.get_security_scopes(service_id="missing")["scopes"], [])
        findings = client.get_security_findings(scope_id="scope-1", severity="critical", status="reported")
        self.assertEqual([f["finding_id"] for f in findings["findings"]], ["cvd-1"])
        self.assertEqual(len(client.get_security_findings()["findings"]), 2)
        posture = client.get_security_posture()
        self.assertEqual(posture["open_critical"], 1)
        self.assertEqual(posture["service_gates"][0]["status"], "blocked")
        self.assertEqual(posture["service_gates"][0]["blocking_findings"], ["cvd-1"])

    def test_compute_sarif_digest(self) -> None:
        import hashlib
        import tempfile
        from pathlib import Path

        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Semgrep"}},
                    "results": [
                        {"ruleId": "r1", "level": "error", "message": {"text": "SECRET-SNIPPET"}},
                        {"ruleId": "r2", "level": "warning"},
                        {"ruleId": "r3"},
                    ],
                },
                {
                    "tool": {"driver": {"name": "Trivy"}},
                    "results": [{"level": "note"}, {"level": "none"}],
                },
            ],
        }
        raw = json.dumps(sarif, indent=2).encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.sarif"
            path.write_bytes(raw)
            summary = compute_sarif_digest(path)
            self.assertEqual(summary["report_digest"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(summary["tool_name"], "Semgrep,Trivy")
            self.assertEqual(summary["runs"], 2)
            self.assertEqual(summary["result_count"], 5)
            self.assertEqual(summary["severity_counts"], {"error": 1, "warning": 2, "note": 1, "none": 1})
            self.assertNotIn("SECRET-SNIPPET", json.dumps(summary))

            bad = Path(tmp) / "bad.sarif"
            bad.write_text(json.dumps({"version": "1.0", "runs": []}), encoding="utf-8")
            with self.assertRaises(ValueError):
                compute_sarif_digest(bad)
            bad.write_text("not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                compute_sarif_digest(bad)

# Merkle inclusion proofs generated by Go chain.BuildTxMerkleProof (blocks of 1, 2, 3, 5, 7 txs).
GO_PROOF_VECTORS = json.loads(
    '{"1":[{"tx_hash":"221b5f1dc0d19efee5161b6736bb74cfc5d5b4ca0f254c60cd4b6c512fbc1661","tx_index":0,"tx_count":1,"block_height":7,"block_hash":"630c7b4b1ce1198da8953359351563587685826ef0310ff136deb6044f320a3c","tx_merkle_root":"221b5f1dc0d19efee5161b6736bb74cfc5d5b4ca0f254c60cd4b6c512fbc1661","steps":[]}],"2":[{"tx_hash":"ba48d9114cb806ad9f60fbec52c60a1bfb4551f49363f6c99e536e27ee07dea6","tx_index":0,"tx_count":2,"block_height":7,"block_hash":"bc5ebfe9cdef0bf9c892d679427d54de91832bdf7835160dbaa525a5f7789e51","tx_merkle_root":"ca9ad53731ffcf1598ca3d66bf7fea6635932a2e6564980be91278556f78a5bc","steps":[{"hash":"ad23e4655c96530accf32170c6d7ab2dfcb1e9972022830bfda5b4a4503abf18","side":"right"}]},{"tx_hash":"ad23e4655c96530accf32170c6d7ab2dfcb1e9972022830bfda5b4a4503abf18","tx_index":1,"tx_count":2,"block_height":7,"block_hash":"bc5ebfe9cdef0bf9c892d679427d54de91832bdf7835160dbaa525a5f7789e51","tx_merkle_root":"ca9ad53731ffcf1598ca3d66bf7fea6635932a2e6564980be91278556f78a5bc","steps":[{"hash":"ba48d9114cb806ad9f60fbec52c60a1bfb4551f49363f6c99e536e27ee07dea6","side":"left"}]}],"3":[{"tx_hash":"523e36588339dc5289d3d4b6599d462948960c083846880f87c94ebc554332ed","tx_index":0,"tx_count":3,"block_height":7,"block_hash":"6327c60946fa83ad712a89e8d5ff9fe256ec22139f01f6e6ce572153a2e07329","tx_merkle_root":"6b2d41e674b22c5e4b33547977bee2414689affb3a93773f37b4d5d723c150ca","steps":[{"hash":"1b9dca91ac795693aaa8b1f4429b2f60575878de65fe36863d899e8b485e10e8","side":"right"},{"hash":"913bcb9b437aec570896429df858ebb2a73a0d6acffc727fc08bcd9636bbd55b","side":"right"}]},{"tx_hash":"1b9dca91ac795693aaa8b1f4429b2f60575878de65fe36863d899e8b485e10e8","tx_index":1,"tx_count":3,"block_height":7,"block_hash":"6327c60946fa83ad712a89e8d5ff9fe256ec22139f01f6e6ce572153a2e07329","tx_merkle_root":"6b2d41e674b22c5e4b33547977bee2414689affb3a93773f37b4d5d723c150ca","steps":[{"hash":"523e36588339dc5289d3d4b6599d462948960c083846880f87c94ebc554332ed","side":"left"},{"hash":"913bcb9b437aec570896429df858ebb2a73a0d6acffc727fc08bcd9636bbd55b","side":"right"}]},{"tx_hash":"76d625b4bf82652d065c65112326e9bacc33992af48da4fb5203b48d153d01fd","tx_index":2,"tx_count":3,"block_height":7,"block_hash":"6327c60946fa83ad712a89e8d5ff9fe256ec22139f01f6e6ce572153a2e07329","tx_merkle_root":"6b2d41e674b22c5e4b33547977bee2414689affb3a93773f37b4d5d723c150ca","steps":[{"hash":"76d625b4bf82652d065c65112326e9bacc33992af48da4fb5203b48d153d01fd","side":"right"},{"hash":"632add78b0e057bfbb8b93bb63d5483f056f91cd67608b2a9677c8ea4e612d12","side":"left"}]}],"5":[{"tx_hash":"72d39148e8d2ce0de89a56a8f48df83e2e5f1ae82ccc0c0f7b5dac840a879ba8","tx_index":0,"tx_count":5,"block_height":7,"block_hash":"fea015dc9c836c02595aee2d11400060529c2b41b5e33b82e541fdd2eeb2c934","tx_merkle_root":"56512925fc545454d2bfef4b52878dc83a02cddb878649f92da5cade9e888d1b","steps":[{"hash":"12e9ae4e725b049d6e4cfbb8095a8b9a2a2e76250866ee0ee1ea7ca2d7ea84ab","side":"right"},{"hash":"4f7f6301830781bc99ed29080498015e19528ec631c8f6817bffd7d7d862ef99","side":"right"},{"hash":"faf86439e2782daa5b89a5dec09ceb3c9d63ecf3203f651373a075c79b963e4f","side":"right"}]},{"tx_hash":"12e9ae4e725b049d6e4cfbb8095a8b9a2a2e76250866ee0ee1ea7ca2d7ea84ab","tx_index":1,"tx_count":5,"block_height":7,"block_hash":"fea015dc9c836c02595aee2d11400060529c2b41b5e33b82e541fdd2eeb2c934","tx_merkle_root":"56512925fc545454d2bfef4b52878dc83a02cddb878649f92da5cade9e888d1b","steps":[{"hash":"72d39148e8d2ce0de89a56a8f48df83e2e5f1ae82ccc0c0f7b5dac840a879ba8","side":"left"},{"hash":"4f7f6301830781bc99ed29080498015e19528ec631c8f6817bffd7d7d862ef99","side":"right"},{"hash":"faf86439e2782daa5b89a5dec09ceb3c9d63ecf3203f651373a075c79b963e4f","side":"right"}]},{"tx_hash":"8b3ff7e26e60c2fbacada34aeb54798bb7c511d0470516af61d462107cd5240b","tx_index":2,"tx_count":5,"block_height":7,"block_hash":"fea015dc9c836c02595aee2d11400060529c2b41b5e33b82e541fdd2eeb2c934","tx_merkle_root":"56512925fc545454d2bfef4b52878dc83a02cddb878649f92da5cade9e888d1b","steps":[{"hash":"1131e209e549c05a347947e5791e82e2a13e190183cbaaa381ba888d39d62c4a","side":"right"},{"hash":"7ca5765efb40c6020937ab2fadf5708e536b6551977aea25deb78f230a854029","side":"left"},{"hash":"faf86439e2782daa5b89a5dec09ceb3c9d63ecf3203f651373a075c79b963e4f","side":"right"}]},{"tx_hash":"1131e209e549c05a347947e5791e82e2a13e190183cbaaa381ba888d39d62c4a","tx_index":3,"tx_count":5,"block_height":7,"block_hash":"fea015dc9c836c02595aee2d11400060529c2b41b5e33b82e541fdd2eeb2c934","tx_merkle_root":"56512925fc545454d2bfef4b52878dc83a02cddb878649f92da5cade9e888d1b","steps":[{"hash":"8b3ff7e26e60c2fbacada34aeb54798bb7c511d0470516af61d462107cd5240b","side":"left"},{"hash":"7ca5765efb40c6020937ab2fadf5708e536b6551977aea25deb78f230a854029","side":"left"},{"hash":"faf86439e2782daa5b89a5dec09ceb3c9d63ecf3203f651373a075c79b963e4f","side":"right"}]},{"tx_hash":"54fb32b3c1f4bd482ca475d18bb0fb51a0cce0937f85dc3e8c0f6cdb53f14789","tx_index":4,"tx_count":5,"block_height":7,"block_hash":"fea015dc9c836c02595aee2d11400060529c2b41b5e33b82e541fdd2eeb2c934","tx_merkle_root":"56512925fc545454d2bfef4b52878dc83a02cddb878649f92da5cade9e888d1b","steps":[{"hash":"54fb32b3c1f4bd482ca475d18bb0fb51a0cce0937f85dc3e8c0f6cdb53f14789","side":"right"},{"hash":"dcb416e94e1d3641a81fea25843ee832a9ad93d4d16c13be7c7fb81a51fb330e","side":"right"},{"hash":"be4831213e022c379a28f3e87a664342cb61121a6cfe7cc5db81e64fe18b4760","side":"left"}]}],"7":[{"tx_hash":"53dfe491f1bf9bf2e21e657f037729b9a0f5035317b491bf48edabd9b72569ab","tx_index":0,"tx_count":7,"block_height":7,"block_hash":"423414085683c4f48238085407d2bbace77207efa9d45fb76e35a24974f7ed86","tx_merkle_root":"f2d58e6de4c09305b2159cf18ce81f983ebe0ccf53b87c6a02091086864eb86e","steps":[{"hash":"20e0d9affc7998b0ec1fa683273b0b83d51c826c1dffc2c5a9c5445080666df5","side":"right"},{"hash":"64ab187d4fd97912f632dfa5496e1ef9ea70b9f217461efb88c441c068c49061","side":"right"},{"hash":"40414079382cd7b199cbf92c55353403c5b984b15620f57fcbaa7831f419377f","side":"right"}]},{"tx_hash":"20e0d9affc7998b0ec1fa683273b0b83d51c826c1dffc2c5a9c5445080666df5","tx_index":1,"tx_count":7,"block_height":7,"block_hash":"423414085683c4f48238085407d2bbace77207efa9d45fb76e35a24974f7ed86","tx_merkle_root":"f2d58e6de4c09305b2159cf18ce81f983ebe0ccf53b87c6a02091086864eb86e","steps":[{"hash":"53dfe491f1bf9bf2e21e657f037729b9a0f5035317b491bf48edabd9b72569ab","side":"left"},{"hash":"64ab187d4fd97912f632dfa5496e1ef9ea70b9f217461efb88c441c068c49061","side":"right"},{"hash":"40414079382cd7b199cbf92c55353403c5b984b15620f57fcbaa7831f419377f","side":"right"}]},{"tx_hash":"fe1add2e5d420a9db112aefd179bf896bf4d89fca307492166f0ad1b8619cae5","tx_index":2,"tx_count":7,"block_height":7,"block_hash":"423414085683c4f48238085407d2bbace77207efa9d45fb76e35a24974f7ed86","tx_merkle_root":"f2d58e6de4c09305b2159cf18ce81f983ebe0ccf53b87c6a02091086864eb86e","steps":[{"hash":"b60a0bb26119a441d31ee46e943d3d0776372a29cf2c7de6396735a536568f0e","side":"right"},{"hash":"572a7458bb2300497722f6b375c0c42315932ce82d1df81318feed349302e2c7","side":"left"},{"hash":"40414079382cd7b199cbf92c55353403c5b984b15620f57fcbaa7831f419377f","side":"right"}]},{"tx_hash":"b60a0bb26119a441d31ee46e943d3d0776372a29cf2c7de6396735a536568f0e","tx_index":3,"tx_count":7,"block_height":7,"block_hash":"423414085683c4f48238085407d2bbace77207efa9d45fb76e35a24974f7ed86","tx_merkle_root":"f2d58e6de4c09305b2159cf18ce81f983ebe0ccf53b87c6a02091086864eb86e","steps":[{"hash":"fe1add2e5d420a9db112aefd179bf896bf4d89fca307492166f0ad1b8619cae5","side":"left"},{"hash":"572a7458bb2300497722f6b375c0c42315932ce82d1df81318feed349302e2c7","side":"left"},{"hash":"40414079382cd7b199cbf92c55353403c5b984b15620f57fcbaa7831f419377f","side":"right"}]},{"tx_hash":"883e06086baf647277a99838f6ccbad7b0ace716eaa20d64f4d0606e77e847ba","tx_index":4,"tx_count":7,"block_height":7,"block_hash":"423414085683c4f48238085407d2bbace77207efa9d45fb76e35a24974f7ed86","tx_merkle_root":"f2d58e6de4c09305b2159cf18ce81f983ebe0ccf53b87c6a02091086864eb86e","steps":[{"hash":"343fad8386ce908d34cac554924f349312dd80adfe279bf055de2e381f2cd381","side":"right"},{"hash":"8eb1ac2025a46f012a0f364fe6a1f77f0b9b887af9a5414b89d8b1e34cdd2b51","side":"right"},{"hash":"078ab3081fa1dd721e0de84b0a190cd558608dc7b20b644d7be38ef84de5b803","side":"left"}]},{"tx_hash":"343fad8386ce908d34cac554924f349312dd80adfe279bf055de2e381f2cd381","tx_index":5,"tx_count":7,"block_height":7,"block_hash":"423414085683c4f48238085407d2bbace77207efa9d45fb76e35a24974f7ed86","tx_merkle_root":"f2d58e6de4c09305b2159cf18ce81f983ebe0ccf53b87c6a02091086864eb86e","steps":[{"hash":"883e06086baf647277a99838f6ccbad7b0ace716eaa20d64f4d0606e77e847ba","side":"left"},{"hash":"8eb1ac2025a46f012a0f364fe6a1f77f0b9b887af9a5414b89d8b1e34cdd2b51","side":"right"},{"hash":"078ab3081fa1dd721e0de84b0a190cd558608dc7b20b644d7be38ef84de5b803","side":"left"}]},{"tx_hash":"f7d9a7f920d9b884a3748dd7583b96a4127ecb2b0994b0fffd23809902afb363","tx_index":6,"tx_count":7,"block_height":7,"block_hash":"423414085683c4f48238085407d2bbace77207efa9d45fb76e35a24974f7ed86","tx_merkle_root":"f2d58e6de4c09305b2159cf18ce81f983ebe0ccf53b87c6a02091086864eb86e","steps":[{"hash":"f7d9a7f920d9b884a3748dd7583b96a4127ecb2b0994b0fffd23809902afb363","side":"right"},{"hash":"e8d9632c105c0546342f3a0423783ffc8cbdbae9f10f22b66420cd63e3660032","side":"left"},{"hash":"078ab3081fa1dd721e0de84b0a190cd558608dc7b20b644d7be38ef84de5b803","side":"left"}]}]}'
)


class MerkleProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), _MockZeroAIDHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_go_vectors_verify_for_every_index(self) -> None:
        self.assertEqual(sorted(GO_PROOF_VECTORS, key=int), ["1", "2", "3", "5", "7"])
        for count, proofs in GO_PROOF_VECTORS.items():
            self.assertEqual(len(proofs), int(count))
            for proof in proofs:
                with self.subTest(count=count, index=proof["tx_index"]):
                    self.assertTrue(verify_merkle_proof(proof))
                    self.assertTrue(verify_merkle_proof({"proof": proof}))
        self.assertEqual(GO_PROOF_VECTORS["1"][0]["steps"], [])

    def test_single_tx_root_is_leaf(self) -> None:
        proof = dict(GO_PROOF_VECTORS["1"][0])
        self.assertEqual(proof["tx_merkle_root"], proof["tx_hash"])
        self.assertTrue(verify_merkle_proof(proof))

    def test_odd_count_duplicated_leaf(self) -> None:
        for count in ("3", "5", "7"):
            last = GO_PROOF_VECTORS[count][-1]
            self.assertEqual(last["steps"][0]["side"], "right")
            self.assertEqual(last["steps"][0]["hash"], last["tx_hash"])
            self.assertTrue(verify_merkle_proof(last))

    def test_tampered_proofs_rejected(self) -> None:
        import copy

        base = GO_PROOF_VECTORS["5"][3]
        other = GO_PROOF_VECTORS["5"][2]

        def flip(h: str) -> str:
            return ("0" if h[0] != "0" else "1") + h[1:]

        mutations = {
            "tx_hash": lambda p: p.__setitem__("tx_hash", other["tx_hash"]),
            "step_hash": lambda p: p["steps"][0].__setitem__("hash", flip(p["steps"][0]["hash"])),
            "step_side": lambda p: p["steps"][0].__setitem__("side", "right"),
            "bad_side": lambda p: p["steps"][1].__setitem__("side", "up"),
            "root": lambda p: p.__setitem__("tx_merkle_root", flip(p["tx_merkle_root"])),
            "missing_step": lambda p: p.__setitem__("steps", p["steps"][:-1]),
            "extra_step": lambda p: p.__setitem__("steps", p["steps"] + [p["steps"][0]]),
            "index": lambda p: p.__setitem__("tx_index", 2),
            "index_range": lambda p: p.__setitem__("tx_index", 5),
            "bad_step_hex": lambda p: p["steps"][0].__setitem__("hash", "zz"),
        }
        for name, mutate in mutations.items():
            proof = copy.deepcopy(base)
            mutate(proof)
            with self.subTest(mutation=name):
                self.assertFalse(verify_merkle_proof(proof))

        last = copy.deepcopy(GO_PROOF_VECTORS["5"][4])
        last["steps"][0]["hash"] = flip(last["steps"][0]["hash"])
        self.assertFalse(verify_merkle_proof(last))

        single = copy.deepcopy(GO_PROOF_VECTORS["1"][0])
        single["tx_hash"] = flip(single["tx_hash"])
        self.assertFalse(verify_merkle_proof(single))

        for bad in (None, [], {}, {"tx_hash": "x"}, "proof"):
            self.assertFalse(verify_merkle_proof(bad))  # type: ignore[arg-type]

    def test_get_tx_proof(self) -> None:
        client = ChainRPCClient(self.base_url)
        bundle = client.get_tx_proof("tx-proof")
        self.assertEqual(bundle["proof"]["tx_hash"], "tx-proof")
        with self.assertRaises(ChainRPCError) as ctx:
            client.get_tx_proof("missing")
        self.assertEqual(ctx.exception.status_code, 404)
        with self.assertRaises(ValueError):
            client.get_tx_proof("  ")

    def test_multisig_and_checkpoint_endpoints(self) -> None:
        client = ChainRPCClient(self.base_url)
        accounts = client.get_multisig_accounts()
        self.assertEqual(accounts["accounts"][0]["multisig_id"], "vault-1")
        self.assertEqual(len(client.get_multisig_proposals()["proposals"]), 3)
        self.assertEqual(len(client.get_multisig_proposals(status="pending")["proposals"]), 2)
        filtered = client.get_multisig_proposals(multisig_id="vault-2", status="pending")["proposals"]
        self.assertEqual([p["proposal_id"] for p in filtered], ["spend-3"])
        self.assertEqual(client.get_latest_checkpoint()["height"], 3)
        self.assertEqual(client.get_latest_checkpoint(height=0)["checkpoint_hash"], "cp0")
        self.assertEqual(client.get_latest_checkpoint(height=2)["height"], 2)
        with self.assertRaises(ValueError):
            client.get_latest_checkpoint(height=-1)

    def test_staking_endpoints(self) -> None:
        client = ChainRPCClient(self.base_url)
        self.assertEqual(len(client.get_staking_delegations()["delegations"]), 2)
        self.assertEqual(
            client.get_staking_delegations(delegator="0ai1aaa")["delegations"][0]["validator"],
            "val-1",
        )
        self.assertEqual(
            client.get_staking_delegations(validator="val-2")["delegations"][0]["delegator"],
            "0ai1bbb",
        )
        self.assertEqual(len(client.get_staking_unbonding()["unbonding"]), 2)
        self.assertEqual(client.get_staking_unbonding(delegator="0ai1bbb")["unbonding"][0]["amount"], 20)
        rewards = client.get_staking_rewards()
        self.assertEqual(rewards["total_accrued"], 10)
        filtered = client.get_staking_rewards(address="0ai1aaa")
        self.assertEqual(filtered["rewards"], [{"address": "0ai1aaa", "amount": 7}])
        self.assertEqual(filtered["total_accrued"], 7)


    def test_webhooks_status_endpoint(self) -> None:
        client = ChainRPCClient(self.base_url)
        status = client.get_webhooks_status()
        self.assertTrue(status["enabled"])
        self.assertEqual(status["targets"][0]["id"], "ops")
        self.assertTrue(status["targets"][0]["signed"])
        self.assertNotIn("secret", json.dumps(status))
        self.assertEqual(status["total_delivered"], 4)


    def test_policy_endpoints(self) -> None:
        client = ChainRPCClient(self.base_url)
        policies = client.get_policies()["policies"]
        self.assertEqual(policies[0]["policy_id"], "pol-a")
        self.assertTrue(policies[0]["block_on_critical_cvd"])
        ok = client.evaluate_policy("svc-good")
        self.assertTrue(ok["compliant"])
        self.assertEqual(ok["violations"], [])
        bad = client.evaluate_policy(" svc-bad ")
        self.assertFalse(bad["compliant"])
        self.assertEqual(bad["violations"][0]["code"], "open_critical_cvd")
        with self.assertRaises(ValueError):
            client.evaluate_policy("  ")

    def test_v2_modules_registry_audit_endpoints(self) -> None:
        client = ChainRPCClient(self.base_url)
        mods = client.get_modules()["modules"]
        self.assertEqual(mods[0]["name"], "bank")
        self.assertEqual(mods[0]["version"], "2.0")
        inv = client.get_module_invariants()
        self.assertTrue(inv["healthy"])
        self.assertEqual(inv["checked_at_height"], 7)
        summary = client.get_registry_summary()["services"]
        self.assertEqual(summary[0]["service_id"], "svc-1")
        self.assertTrue(summary[0]["compliant"])
        bundle = client.get_audit_bundle()
        self.assertEqual(bundle["schema_version"], "2.0")
        self.assertEqual(bundle["height"], 7)
        self.assertTrue(bundle["invariants"]["healthy"])
        st = client.status()
        self.assertEqual(st["version"], "v2.1.0")
        self.assertEqual(st["commit"], "abc123def456")
        rep = client.readiness()
        self.assertEqual(rep["version"], "v2.1.0")
        self.assertEqual(rep["commit"], "abc123def456")


    def test_v24_fees_and_tx_receipt_sdk_and_cli(self) -> None:
        client = ChainRPCClient(self.base_url)
        fees = client.fees()
        self.assertEqual(fees["current_base_fee"], 1200)
        self.assertEqual(fees["burn_bps"], 2000)
        self.assertEqual(fees["burned_fees"], 500)

        tx_hash = "a" * 64
        receipt = client.tx_receipt(tx_hash)
        self.assertEqual(receipt["status"], "ok")
        self.assertEqual(receipt["burned_fee"], 500)
        self.assertEqual(receipt["validator_tip"], 2000)
        self.assertTrue(verify_merkle_proof(receipt["merkle_proof"]))

        with self.assertRaises(ValueError):
            client.tx_receipt("   ")

        buf_fees = io.StringIO()
        with redirect_stdout(buf_fees):
            rc = main(["--rpc", self.base_url, "fees"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf_fees.getvalue())["min_base_fee"], 1000)

        buf_rcpt = io.StringIO()
        with redirect_stdout(buf_rcpt):
            rc = main(["--rpc", self.base_url, "--tx-hash", tx_hash, "tx-receipt"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf_rcpt.getvalue())["tx_hash"], tx_hash)


    def test_v25_upgrade_plan_sdk_and_cli(self) -> None:
        client = ChainRPCClient(self.base_url)
        plan = client.upgrade_plan()
        self.assertEqual(plan["current_version"], "v2.5.0")
        self.assertFalse(plan["halt_required"])
        self.assertEqual(plan["blocks_remaining"], 3)
        self.assertEqual(plan["active_plan"]["name"], "v2.6.0-hsm-sentry")
        self.assertEqual(plan["active_plan"]["target_version"], "v2.6.0")
        self.assertEqual(plan["active_plan"]["upgrade_height"], 10)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--rpc", self.base_url, "upgrade-plan"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["active_plan"]["status"], "scheduled")

    def test_validator_key_rotations_and_cli(self) -> None:
        client = ChainRPCClient(self.base_url)
        res = client.validator_key_rotations()
        self.assertEqual(len(res["rotations"]), 1)
        self.assertEqual(res["rotations"][0]["height"], 42)
        self.assertEqual(res["rotations"][0]["reason"], "scheduled quarterly HSM key rotation")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--rpc", self.base_url, "validator-key-rotations"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed["rotations"]), 1)
        self.assertEqual(parsed["rotations"][0]["new_pub_key"], "b" * 64)


    def test_v3_light_client_and_federation(self) -> None:
        client = ChainRPCClient(self.base_url)
        proof = client.light_client_proof(height=5)
        self.assertEqual(proof["schema_version"], "3.0")
        self.assertEqual(proof["chain_id"], "0ai-mainnet-1")
        self.assertEqual(proof["height"], 5)

        chains = client.federation_chains()
        self.assertEqual(chains["count"], 1)
        self.assertEqual(chains["chains"][0]["chain_id"], "0ai-mainnet-1")

        proofs = client.federation_proofs(chain_id="0ai-mainnet-1")
        self.assertEqual(proofs["count"], 1)
        self.assertEqual(proofs["proofs"][0]["subject_id"], "att-1")

        empty = client.federation_proofs(chain_id="other-chain")
        self.assertEqual(empty["count"], 0)

        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["--rpc", self.base_url, "federation-chains"]), 0)
        self.assertEqual(json.loads(out.getvalue())["count"], 1)


class WebhookSignatureTests(unittest.TestCase):
    def test_verify_webhook_signature(self) -> None:
        import hashlib
        import hmac

        secret = "s3cr3t"
        timestamp = "2026-12-27T17:00:00Z"
        payload = b'{"event":"block_committed","height":7}'
        digest = hmac.new(secret.encode(), timestamp.encode() + b"." + payload, hashlib.sha256).hexdigest()
        signature = "sha256=" + digest
        self.assertTrue(verify_webhook_signature(secret, timestamp, payload, signature))