"""Unit tests for JSON and CSV report exporters."""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.exporters import export_csv, export_json
from src.models import PortResult, PortState, ScanReport, ScanSummary, TargetScope


def _sample_report() -> ScanReport:
    return ScanReport(
        target="127.0.0.1",
        resolved_ip="127.0.0.1",
        scope=TargetScope.LOOPBACK,
        started_at="2026-12-18T15:00:00+00:00",
        finished_at="2026-12-18T15:00:01+00:00",
        config={"port_count": 2, "timeout": 1.0, "concurrency": 50, "delay": 0.01},
        summary=ScanSummary(
            total_ports=2,
            open_count=1,
            closed_count=1,
            filtered_count=0,
            duration_seconds=0.125,
        ),
        results=[
            PortResult(
                port=80,
                state=PortState.OPEN,
                service="http",
                latency_ms=1.234,
                reason="syn-ack",
                banner='HTTP/1.1 200 OK, "Test"',
            ),
            PortResult(
                port=81,
                state=PortState.CLOSED,
                service="unknown",
                latency_ms=0.456,
                reason="rst",
                banner=None,
            ),
        ],
    )


class TestExporters(unittest.TestCase):
    def test_export_json_roundtrip(self) -> None:
        report = _sample_report()
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "nested" / "report.json"
            written = export_json(report, out_path)
            self.assertTrue(written.exists())
            parsed = json.loads(written.read_text(encoding="utf-8"))

        self.assertEqual(parsed["target"], "127.0.0.1")
        self.assertEqual(parsed["summary"]["open_count"], 1)
        self.assertEqual(parsed["results"][0]["port"], 80)
        self.assertEqual(parsed["results"][0]["state"], "open")

    def test_export_csv_roundtrip_with_escaping(self) -> None:
        report = _sample_report()
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "report.csv"
            written = export_csv(report, out_path)
            self.assertTrue(written.exists())
            with written.open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))

        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["port"], "80")
        self.assertEqual(rows[0]["state"], "open")
        self.assertEqual(rows[0]["banner"], 'HTTP/1.1 200 OK, "Test"')
        self.assertEqual(rows[1]["port"], "81")
        self.assertEqual(rows[1]["banner"], "")


if __name__ == "__main__":
    unittest.main()
