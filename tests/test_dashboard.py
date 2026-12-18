"""Unit tests for the lightweight web dashboard helpers and API logic."""

from __future__ import annotations

import socket
import unittest
from unittest.mock import patch

from src.dashboard import DashboardState, execute_dashboard_scan, make_handler, render_dashboard_html
from src.guardrails import ResolvedTarget
from src.models import PortResult, PortState, ScanReport, ScanSummary, TargetScope


class TestDashboard(unittest.TestCase):
    def test_render_html_includes_authorization_notice(self) -> None:
        page = render_dashboard_html()
        self.assertIn("AUTHORIZED USE ONLY", page)
        self.assertIn("TCP Port Scanner Dashboard", page)
        self.assertIn("/api/scan", page)

    def test_handler_resolves_direct_and_rewritten_routes(self) -> None:
        handler_cls = make_handler(DashboardState())
        self.assertEqual(handler_cls._resolve_route("/"), "home")
        self.assertEqual(handler_cls._resolve_route("/api/index"), "home")
        self.assertEqual(handler_cls._resolve_route("/api/report"), "report")
        self.assertEqual(handler_cls._resolve_route("/api/index?route=report"), "report")
        self.assertEqual(handler_cls._resolve_route("/api/scan"), "scan")
        self.assertEqual(handler_cls._resolve_route("/api/index?route=scan"), "scan")
        self.assertEqual(handler_cls._resolve_route("/api/export/json"), "export-json")
        self.assertEqual(handler_cls._resolve_route("/api/index?route=export-csv"), "export-csv")

    def test_execute_dashboard_scan_rejects_excessive_port_count(self) -> None:
        state = DashboardState()
        status, body = execute_dashboard_scan({"target": "127.0.0.1", "ports": "1-200"}, state)
        self.assertEqual(status, 400)
        self.assertIn("capped at 100 ports", body["error"])

    def test_execute_dashboard_scan_blocks_external_by_default(self) -> None:
        state = DashboardState()
        external = ResolvedTarget("example.com", "93.184.216.34", TargetScope.EXTERNAL, socket.AF_INET)

        with patch("src.scanner.resolve_target", return_value=external):
            status, body = execute_dashboard_scan(
                {"target": "example.com", "ports": "80", "allow_external": False},
                state,
            )

        self.assertEqual(status, 403)
        self.assertIn("Blocked", body["error"])
        self.assertIsNone(state.get_report())

    def test_execute_dashboard_scan_returns_400_on_bad_ports(self) -> None:
        state = DashboardState()
        status, body = execute_dashboard_scan({"target": "127.0.0.1", "ports": "0"}, state)
        self.assertEqual(status, 400)
        self.assertIn("Port 0", body["error"])

    def test_execute_dashboard_scan_updates_state_on_success(self) -> None:
        state = DashboardState()
        fake_report = ScanReport(
            target="127.0.0.1",
            resolved_ip="127.0.0.1",
            scope=TargetScope.LOOPBACK,
            started_at="2026-12-18T15:00:00+00:00",
            finished_at="2026-12-18T15:00:00+00:00",
            config={"port_count": 1},
            summary=ScanSummary(1, 1, 0, 0, 0.01),
            results=[PortResult(8000, PortState.OPEN, "http-alt", 0.5, "syn-ack", None)],
        )

        async def fake_scan(self, resolved=None, on_result=None):
            return fake_report

        with patch("src.dashboard.PortScanner.scan", new=fake_scan):
            status, body = execute_dashboard_scan(
                {"target": "127.0.0.1", "ports": "8000"},
                state,
            )

        self.assertEqual(status, 200)
        self.assertEqual(body["summary"]["open_count"], 1)
        self.assertIsNotNone(state.get_report())


if __name__ == "__main__":
    unittest.main()
