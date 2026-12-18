"""Export scan reports to JSON and CSV formats."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from src.models import ScanReport

CSV_FIELDNAMES = ("port", "state", "service", "latency_ms", "reason", "banner")


def report_to_json(report: ScanReport, indent: int = 2) -> str:
    """Serialize a ScanReport to a formatted JSON string."""
    return json.dumps(report.to_dict(), indent=indent)


def report_to_csv(report: ScanReport) -> str:
    """Serialize a ScanReport's port results to a CSV string with headers."""
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDNAMES, lineterminator="\n")
    writer.writeheader()
    for result in report.results:
        row = result.to_dict()
        row["banner"] = row["banner"] or ""
        writer.writerow(row)
    return buffer.getvalue()


def export_json(report: ScanReport, output_path: str | Path) -> Path:
    """Write a ScanReport to a JSON file and return the resolved path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report_to_json(report) + "\n", encoding="utf-8")
    return path


def export_csv(report: ScanReport, output_path: str | Path) -> Path:
    """Write a ScanReport's results to a CSV file and return the resolved path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report_to_csv(report), encoding="utf-8")
    return path
