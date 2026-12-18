"""Command-line interface for the educational TCP Port Scanner."""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from typing import TextIO

from src.exporters import export_csv, export_json
from src.guardrails import AUTHORIZATION_NOTICE, check_target_authorization, resolve_target
from src.models import PortResult, PortState, ScanConfig, ScanReport
from src.scanner import PortScanner
from src.services import DEFAULT_PORTS, parse_ports


def build_parser() -> argparse.ArgumentParser:
    """Construct and return the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="port-scanner",
        description=(
            "Educational TCP Connect Port Scanner (localhost-first with ethical guardrails)."
        ),
    )
    parser.add_argument(
        "-t",
        "--target",
        default="127.0.0.1",
        help="Target IP address or hostname (default: 127.0.0.1).",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default=None,
        help="Port spec: single ('80'), list ('22,80,443'), range ('1-1024'), or mixed. Defaults to 24 common ports.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Per-port TCP connect timeout in seconds (default: 1.0).",
    )
    parser.add_argument(
        "-c",
        "--concurrency",
        type=int,
        default=100,
        help="Maximum concurrent socket probes (default: 100).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.01,
        help="Polite delay between probe starts in seconds (default: 0.01).",
    )
    parser.add_argument(
        "--banner",
        action="store_true",
        help="Attempt lightweight banner grabbing with safe truncation on open ports.",
    )
    parser.add_argument(
        "--banner-max-len",
        type=int,
        default=120,
        help="Maximum banner length before truncation (default: 120).",
    )
    parser.add_argument(
        "--show-all",
        action="store_true",
        help="Display all scanned ports in terminal output instead of filtering large closed lists.",
    )
    parser.add_argument(
        "--json",
        dest="json_path",
        default=None,
        help="Export scan report to a JSON file path.",
    )
    parser.add_argument(
        "--csv",
        dest="csv_path",
        default=None,
        help="Export scan results to a CSV file path.",
    )
    parser.add_argument(
        "--allow-external",
        action="store_true",
        help="Explicitly permit scanning non-local/public IP targets (requires owner permission).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress live progress updates during scanning.",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Launch the lightweight local web dashboard after scanning (or standalone with --web-only).",
    )
    parser.add_argument(
        "--web-only",
        action="store_true",
        help="Launch the lightweight local web dashboard immediately without running a CLI scan first.",
    )
    parser.add_argument(
        "--web-port",
        type=int,
        default=8765,
        help="Port for the local web dashboard (default: 8765).",
    )
    return parser


def _colorize(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"\033[{code}m{text}\033[0m"


def _format_state(state: PortState, use_color: bool) -> str:
    padded = f"{state.value:<8}"
    if state == PortState.OPEN:
        return _colorize(padded, "32;1", use_color)
    if state == PortState.FILTERED:
        return _colorize(padded, "33;1", use_color)
    return _colorize(padded, "90", use_color)


def format_report(
    report: ScanReport,
    show_all: bool = False,
    include_banner: bool = False,
    use_color: bool = True,
) -> str:
    """Format a ScanReport into a clean terminal summary and table."""
    lines: list[str] = []
    lines.append(
        f"Scan Target: {report.target} ({report.resolved_ip}) | Scope: {report.scope.value}"
    )
    lines.append(
        f"Summary: {report.summary.total_ports} scanned | "
        f"{report.summary.open_count} open | "
        f"{report.summary.closed_count} closed | "
        f"{report.summary.filtered_count} filtered | "
        f"Duration: {report.summary.duration_seconds:.3f}s"
    )
    lines.append("")

    if show_all or len(report.results) <= 25:
        visible = report.results
    else:
        visible = [r for r in report.results if r.state != PortState.CLOSED]
        if report.summary.filtered_count > 20:
            visible = [r for r in report.results if r.state == PortState.OPEN]

    if not visible:
        lines.append("No open (or shown) ports discovered. Re-run with --show-all to list every closed/filtered port.")
        return "\n".join(lines)

    header = f"{'PORT':<10} {'STATE':<8} {'SERVICE':<16} {'LATENCY':>9}  {'REASON':<14}"
    if include_banner:
        header += "  BANNER"
    lines.append(header)
    lines.append("-" * len(header))

    for item in visible:
        port_col = f"{item.port}/tcp"
        state_col = _format_state(item.state, use_color)
        row = f"{port_col:<10} {state_col} {item.service:<16} {item.latency_ms:>7.2f}ms  {item.reason:<14}"
        if include_banner:
            row += f"  {item.banner or '-'}"
        lines.append(row)

    hidden_count = len(report.results) - len(visible)
    if hidden_count > 0:
        lines.append("")
        lines.append(f"({hidden_count} non-open port(s) omitted; pass --show-all or export JSON/CSV to inspect all.)")

    return "\n".join(lines)


def _print_notice(stream: TextIO, use_color: bool) -> None:
    border = "=" * 76
    print(border, file=stream)
    print(_colorize(AUTHORIZATION_NOTICE, "33", use_color), file=stream)
    print(border, file=stream)


def main(
    argv: Sequence[str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entry point returning an integer process exit code."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)

    use_color = (not args.no_color) and hasattr(out, "isatty") and out.isatty()
    _print_notice(out, use_color)

    if args.web_only:
        from src.dashboard import serve_dashboard

        serve_dashboard(initial_report=None, port=args.web_port)
        return 0

    try:
        ports = parse_ports(args.ports) if args.ports else DEFAULT_PORTS
        config = ScanConfig(
            target=args.target,
            ports=ports,
            timeout=args.timeout,
            concurrency=args.concurrency,
            delay=args.delay,
            grab_banner=args.banner,
            banner_max_len=args.banner_max_len,
            allow_external=args.allow_external,
        )
        scanner = PortScanner(config)
        resolved = resolve_target(config.target)
        allowed, guardrail_msg = check_target_authorization(
            resolved,
            allow_external=config.allow_external,
        )
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=err)
        return 2

    if guardrail_msg:
        target_stream = err if not allowed else out
        print(_colorize(guardrail_msg, "31;1" if not allowed else "33", use_color), file=target_stream)

    if not allowed:
        return 2

    show_progress = (not args.quiet) and hasattr(out, "isatty") and out.isatty()
    open_seen = 0

    def _on_progress(result: PortResult, done: int, total: int) -> None:
        nonlocal open_seen
        if result.state == PortState.OPEN:
            open_seen += 1
        if show_progress:
            print(
                f"\rScanning {resolved.resolved_ip} [{done}/{total}] open: {open_seen}",
                end="",
                file=out,
                flush=True,
            )

    report = asyncio.run(scanner.scan(resolved=resolved, on_result=_on_progress))
    if show_progress:
        print("\r" + " " * 64 + "\r", end="", file=out)

    print(
        format_report(
            report,
            show_all=args.show_all,
            include_banner=args.banner,
            use_color=use_color,
        ),
        file=out,
    )

    if args.json_path:
        saved_json = export_json(report, args.json_path)
        print(f"Saved JSON report to: {saved_json}", file=out)

    if args.csv_path:
        saved_csv = export_csv(report, args.csv_path)
        print(f"Saved CSV report to: {saved_csv}", file=out)

    if args.web:
        from src.dashboard import serve_dashboard

        serve_dashboard(initial_report=report, port=args.web_port)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
