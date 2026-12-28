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
            "/status": {"chain_id": "0ai-assurance-1", "height": 5, "state_root": "abc123"},
            "/params": {"paused": False, "proposal_bond": 10000000, "treasury_balance": 99000000000},
            "/consensus": {"total_voting_power": 100, "quorum_voting_power": 67},
            "/validators": {"validators": [{"id": "val-1", "voting_power": 20}]},
            "/gov/proposals": {"proposals": [{"id": 1, "status": "passed", "executed": True}]},
            "/gov/signers": {"signer_epoch": 1, "active_signers": ["signer-a", "signer-b"]},
            "/attestations": {"attestations": [{"id": "att-1", "status": "finalized", "verdict": "pass"}]},
            "/verify": {"valid": True, "blocks_verified": 6, "transactions_total": 5},
            "/snapshots": {"snapshots": [{"height": 5, "snapshot_hash": "snap5"}]},
            "/snapshot": {"height": 5, "snapshot_hash": "snap5", "chain_id": "0ai-assurance-1"},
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


if __name__ == "__main__":
    unittest.main()
