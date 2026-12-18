"""Unit tests for the CLI using mocked target resolution and socket scanning."""

from __future__ import annotations

import io
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.cli import main
from src.guardrails import ResolvedTarget
from src.models import PortResult, PortState, ScanReport, ScanSummary, TargetScope


class TestCli(unittest.TestCase):
    def test_localhost_scan_and_exports(self) -> None:
        resolved = ResolvedTarget("127.0.0.1", "127.0.0.1", TargetScope.LOOPBACK, socket.AF_INET)
        fake_report = ScanReport(
            target="127.0.0.1",
            resolved_ip="127.0.0.1",
            scope=TargetScope.LOOPBACK,
            started_at="2026-12-18T15:00:00+00:00",
            finished_at="2026-12-18T15:00:00+00:00",
            config={"port_count": 2},
            summary=ScanSummary(2, 1, 1, 0, 0.05),
            results=[
                PortResult(22, PortState.OPEN, "ssh", 1.1, "syn-ack", "SSH-2.0-Mock"),
                PortResult(80, PortState.CLOSED, "http", 0.3, "rst", None),
            ],
        )

        stdout = io.StringIO()
        stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as tmpdir:
            json_file = Path(tmpdir) / "out.json"
            csv_file = Path(tmpdir) / "out.csv"

            async def fake_scan(self, resolved=None, on_result=None):
                return fake_report

            with (
                patch("src.cli.resolve_target", return_value=resolved),
                patch("src.cli.PortScanner.scan", new=fake_scan),
            ):
                exit_code = main(
                    [
                        "-t",
                        "127.0.0.1",
                        "-p",
                        "22,80",
                        "--banner",
                        "--no-color",
                        "--json",
                        str(json_file),
                        "--csv",
                        str(csv_file),
                    ],
                    stdout=stdout,
                    stderr=stderr,
                )

            self.assertEqual(exit_code, 0)
            output = stdout.getvalue()
            self.assertIn("AUTHORIZED USE ONLY", output)
            self.assertIn("22/tcp", output)
            self.assertIn("SSH-2.0-Mock", output)
            self.assertTrue(json_file.exists())
            self.assertTrue(csv_file.exists())
            parsed = json.loads(json_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["summary"]["open_count"], 1)

    def test_external_target_blocked_without_flag(self) -> None:
        external = ResolvedTarget("example.com", "93.184.216.34", TargetScope.EXTERNAL, socket.AF_INET)
        stdout = io.StringIO()
        stderr = io.StringIO()

        with patch("src.cli.resolve_target", return_value=external):
            exit_code = main(["-t", "example.com", "-p", "80", "--no-color"], stdout=stdout, stderr=stderr)

        self.assertEqual(exit_code, 2)
        self.assertIn("Blocked by safety guardrail", stderr.getvalue())

    def test_invalid_port_spec_returns_exit_code_2(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        exit_code = main(["-p", "99999", "--no-color"], stdout=stdout, stderr=stderr)
        self.assertEqual(exit_code, 2)
        self.assertIn("Configuration error", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
