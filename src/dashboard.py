"""Lightweight local-only web dashboard using Python's standard library http.server."""

from __future__ import annotations

import asyncio
import html
import json
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from src.exporters import report_to_csv, report_to_json
from src.guardrails import AUTHORIZATION_NOTICE
from src.models import ScanConfig, ScanReport
from src.scanner import PortScanner
from src.services import DEFAULT_PORTS, parse_ports


class DashboardState:
    """Thread-safe container holding the most recent ScanReport."""

    def __init__(self, initial_report: ScanReport | None = None) -> None:
        self._lock = threading.Lock()
        self._report: ScanReport | None = initial_report

    def get_report(self) -> ScanReport | None:
        with self._lock:
            return self._report

    def set_report(self, report: ScanReport) -> None:
        with self._lock:
            self._report = report


def render_dashboard_html(notice: str = AUTHORIZATION_NOTICE) -> str:
    """Render the self-contained HTML/CSS/JS dashboard page."""
    escaped_notice = html.escape(notice).replace("\n", " ")
    default_ports_str = ",".join(str(p) for p in DEFAULT_PORTS)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>TCP Port Scanner — Coursework Dashboard</title>
  <style>
    :root {{
      --bg: #0b1020;
      --panel: #131b31;
      --border: #243052;
      --text: #e6ecff;
      --muted: #96a4c9;
      --accent: #4ea1ff;
      --open: #22c55e;
      --closed: #94a3b8;
      --filtered: #f59e0b;
      --danger: #ef4444;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1120px; margin: 0 auto; padding: 24px; }}
    header {{
      display: flex; flex-wrap: wrap; justify-content: space-between;
      align-items: center; gap: 12px; margin-bottom: 16px;
    }}
    h1 {{ margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }}
    .subtitle {{ color: var(--muted); font-size: 0.9rem; }}
    .notice {{
      background: rgba(245, 158, 11, 0.12);
      border: 1px solid rgba(245, 158, 11, 0.4);
      border-radius: 10px;
      padding: 12px 16px;
      color: #fde68a;
      font-size: 0.88rem;
      margin-bottom: 20px;
    }}
    .panel {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
      margin-bottom: 20px;
    }}
    .form-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 12px;
      align-items: end;
    }}
    label {{ display: block; font-size: 0.8rem; color: var(--muted); margin-bottom: 4px; }}
    input[type="text"], input[type="number"] {{
      width: 100%; padding: 8px 10px; border-radius: 8px;
      border: 1px solid var(--border); background: #0d1426; color: var(--text);
      font-size: 0.9rem;
    }}
    .checkbox-row {{
      display: flex; align-items: center; gap: 8px; padding: 8px 0;
      font-size: 0.88rem; color: var(--muted);
    }}
    .btn {{
      padding: 9px 15px; border-radius: 8px; border: 1px solid transparent;
      font-weight: 600; font-size: 0.88rem; cursor: pointer;
      background: var(--accent); color: #061024;
    }}
    .btn:disabled {{ opacity: 0.55; cursor: not-allowed; }}
    .btn-secondary {{
      background: #1b2644; color: var(--text); border-color: var(--border);
      text-decoration: none; display: inline-block;
    }}
    .cards {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px; margin-bottom: 20px;
    }}
    .card {{
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; padding: 14px;
    }}
    .card-label {{ font-size: 0.78rem; color: var(--muted); text-transform: uppercase; }}
    .card-value {{ font-size: 1.5rem; font-weight: 700; margin-top: 4px; }}
    .toolbar {{
      display: flex; flex-wrap: wrap; justify-content: space-between;
      align-items: center; gap: 10px; margin-bottom: 12px;
    }}
    .filters button {{
      background: #0d1426; color: var(--muted); border: 1px solid var(--border);
      border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 0.84rem;
    }}
    .filters button.active {{
      background: var(--accent); color: #061024; border-color: var(--accent); font-weight: 600;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
    .badge {{
      display: inline-block; padding: 2px 9px; border-radius: 999px;
      font-size: 0.78rem; font-weight: 600; text-transform: uppercase;
    }}
    .badge-open {{ background: rgba(34, 197, 94, 0.16); color: var(--open); }}
    .badge-closed {{ background: rgba(148, 163, 184, 0.16); color: var(--closed); }}
    .badge-filtered {{ background: rgba(245, 158, 11, 0.16); color: var(--filtered); }}
    .status-msg {{ margin-top: 10px; font-size: 0.88rem; color: var(--muted); }}
    .status-err {{ color: var(--danger); }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>TCP Port Scanner Dashboard</h1>
        <div class="subtitle">Computer Networks Course Project &middot; Localhost-First Connect Scanner</div>
      </div>
      <div style="display:flex; gap:8px;">
        <button id="export-json-btn" class="btn btn-secondary" type="button">Export JSON</button>
        <button id="export-csv-btn" class="btn btn-secondary" type="button">Export CSV</button>
      </div>
    </header>

    <div class="notice"><strong>Ethics &amp; Guardrails:</strong> {escaped_notice}</div>

    <div class="panel">
      <form id="scan-form">
        <div class="form-grid">
          <div>
            <label for="target">Target IP / Hostname</label>
            <input id="target" type="text" value="127.0.0.1" required />
          </div>
          <div>
            <label for="ports">Ports (single, list, range)</label>
            <input id="ports" type="text" value="{default_ports_str}" required />
          </div>
          <div>
            <label for="timeout">Timeout (s)</label>
            <input id="timeout" type="number" step="0.1" min="0.1" value="1.0" />
          </div>
          <div>
            <label for="concurrency">Concurrency</label>
            <input id="concurrency" type="number" min="1" max="500" value="100" />
          </div>
          <div>
            <label for="delay">Polite Delay (s)</label>
            <input id="delay" type="number" step="0.005" min="0" value="0.01" />
          </div>
          <div>
            <button id="run-btn" class="btn" type="submit">Run Scan</button>
          </div>
        </div>
        <div style="display:flex; flex-wrap:wrap; gap:20px; margin-top:8px;">
          <label class="checkbox-row">
            <input id="grab-banner" type="checkbox" /> Grab lightweight banners (truncated)
          </label>
          <label class="checkbox-row">
            <input id="allow-external" type="checkbox" /> Allow external target (explicit permission required)
          </label>
        </div>
        <div id="status" class="status-msg"></div>
      </form>
    </div>

    <div class="cards" id="summary-cards">
      <div class="card"><div class="card-label">Target</div><div class="card-value" id="c-target" style="font-size:1.1rem;">-</div></div>
      <div class="card"><div class="card-label">Total Ports</div><div class="card-value" id="c-total">0</div></div>
      <div class="card"><div class="card-label">Open</div><div class="card-value" id="c-open" style="color:var(--open);">0</div></div>
      <div class="card"><div class="card-label">Closed</div><div class="card-value" id="c-closed" style="color:var(--closed);">0</div></div>
      <div class="card"><div class="card-label">Filtered</div><div class="card-value" id="c-filtered" style="color:var(--filtered);">0</div></div>
      <div class="card"><div class="card-label">Duration</div><div class="card-value" id="c-dur">0s</div></div>
    </div>

    <div class="panel">
      <div class="toolbar">
        <div class="filters">
          <button type="button" class="active" data-filter="all">All</button>
          <button type="button" data-filter="open">Open</button>
          <button type="button" data-filter="closed">Closed</button>
          <button type="button" data-filter="filtered">Filtered</button>
        </div>
        <input id="search" type="text" placeholder="Filter by port, service, or banner..." style="max-width:260px;" />
      </div>
      <table>
        <thead>
          <tr>
            <th>Port</th>
            <th>State</th>
            <th>Service</th>
            <th>Latency</th>
            <th>Reason</th>
            <th>Banner</th>
          </tr>
        </thead>
        <tbody id="results-body">
          <tr><td colspan="6" style="color:var(--muted);">No scan loaded yet. Run a scan above to inspect results.</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <script>
    let currentReport = null;
    let activeFilter = "all";

    function escapeHtml(text) {{
      return String(text ?? "").replace(/[&<>"']/g, (ch) => ({{
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
      }}[ch]));
    }}

    function renderReport(report) {{
      currentReport = report;
      if (!report) return;
      document.getElementById("c-target").textContent = `${{report.target}} (${{report.resolved_ip}})`;
      document.getElementById("c-total").textContent = report.summary.total_ports;
      document.getElementById("c-open").textContent = report.summary.open_count;
      document.getElementById("c-closed").textContent = report.summary.closed_count;
      document.getElementById("c-filtered").textContent = report.summary.filtered_count;
      document.getElementById("c-dur").textContent = `${{report.summary.duration_seconds}}s`;
      renderRows();
    }}

    function renderRows() {{
      const tbody = document.getElementById("results-body");
      if (!currentReport || !currentReport.results.length) {{
        tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted);">No results.</td></tr>';
        return;
      }}
      const q = document.getElementById("search").value.trim().toLowerCase();
      const rows = currentReport.results.filter((r) => {{
        if (activeFilter !== "all" && r.state !== activeFilter) return false;
        if (!q) return true;
        return String(r.port).includes(q) ||
          r.service.toLowerCase().includes(q) ||
          (r.banner || "").toLowerCase().includes(q) ||
          r.reason.toLowerCase().includes(q);
      }});
      if (!rows.length) {{
        tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted);">No matching ports for current filter.</td></tr>';
        return;
      }}
      tbody.innerHTML = rows.map((r) => `
        <tr>
          <td><code>${{r.port}}/tcp</code></td>
          <td><span class="badge badge-${{escapeHtml(r.state)}}">${{escapeHtml(r.state)}}</span></td>
          <td>${{escapeHtml(r.service)}}</td>
          <td>${{r.latency_ms}} ms</td>
          <td><code>${{escapeHtml(r.reason)}}</code></td>
          <td><code>${{escapeHtml(r.banner || "-")}}</code></td>
        </tr>
      `).join("");
    }}

    document.querySelectorAll(".filters button").forEach((btn) => {{
      btn.addEventListener("click", () => {{
        document.querySelectorAll(".filters button").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeFilter = btn.dataset.filter;
        renderRows();
      }});
    }});
    document.getElementById("search").addEventListener("input", renderRows);

    document.getElementById("scan-form").addEventListener("submit", async (e) => {{
      e.preventDefault();
      const status = document.getElementById("status");
      const btn = document.getElementById("run-btn");
      status.className = "status-msg";
      status.textContent = "Scanning...";
      btn.disabled = true;
      try {{
        const res = await fetch("/api/scan", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{
            target: document.getElementById("target").value,
            ports: document.getElementById("ports").value,
            timeout: Number(document.getElementById("timeout").value),
            concurrency: Number(document.getElementById("concurrency").value),
            delay: Number(document.getElementById("delay").value),
            grab_banner: document.getElementById("grab-banner").checked,
            allow_external: document.getElementById("allow-external").checked,
          }})
        }});
        const data = await res.json();
        if (!res.ok) {{
          status.className = "status-msg status-err";
          status.textContent = data.error || "Scan failed.";
          return;
        }}
        status.textContent = `Completed scan of ${{data.summary.total_ports}} port(s) in ${{data.summary.duration_seconds}}s.`;
        renderReport(data);
      }} catch (err) {{
        status.className = "status-msg status-err";
        status.textContent = String(err);
      }} finally {{
        btn.disabled = false;
      }}
    }});

    fetch("/api/report").then((r) => r.json()).then((data) => {{
      if (data && data.report) renderReport(data.report);
    }});

    function downloadText(filename, content, mimeType) {{
      const blob = new Blob([content], {{ type: mimeType }});
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    }}

    document.getElementById("export-json-btn").addEventListener("click", () => {{
      if (!currentReport) {{
        window.location.href = "/api/export/json";
        return;
      }}
      downloadText("scan_report.json", JSON.stringify(currentReport, null, 2) + "\\n", "application/json");
    }});

    document.getElementById("export-csv-btn").addEventListener("click", () => {{
      if (!currentReport) {{
        window.location.href = "/api/export/csv";
        return;
      }}
      const headers = ["port", "state", "service", "latency_ms", "reason", "banner"];
      const csvEscape = (val) => {{
        const s = String(val ?? "");
        return /[",\\n\\r]/.test(s) ? `"${{s.replace(/"/g, '""')}}"` : s;
      }};
      const lines = [headers.join(",")];
      for (const row of currentReport.results) {{
        lines.push(headers.map((h) => csvEscape(h === "banner" ? (row.banner || "") : row[h])).join(","));
      }}
      downloadText("scan_report.csv", lines.join("\\n") + "\\n", "text/csv");
    }});
  </script>
</body>
</html>
"""


MAX_WEB_PORTS = 100
MAX_WEB_TIMEOUT = 5.0


def execute_dashboard_scan(payload: dict[str, Any], state: DashboardState) -> tuple[int, dict[str, Any]]:
    """Validate an API scan request, execute the scan, and update DashboardState."""
    try:
        target = str(payload.get("target") or "127.0.0.1").strip()
        ports_raw = str(payload.get("ports") or "").strip()
        ports = parse_ports(ports_raw) if ports_raw else DEFAULT_PORTS
        if len(ports) > MAX_WEB_PORTS:
            raise ValueError(
                f"Web dashboard scans are capped at {MAX_WEB_PORTS} ports per request (got {len(ports)}). "
                "Use the CLI for larger ranges."
            )
        timeout = min(float(payload.get("timeout", 1.0)), MAX_WEB_TIMEOUT)
        config = ScanConfig(
            target=target,
            ports=ports,
            timeout=timeout,
            concurrency=int(payload.get("concurrency", 100)),
            delay=float(payload.get("delay", 0.01)),
            grab_banner=bool(payload.get("grab_banner", False)),
            allow_external=bool(payload.get("allow_external", False)),
        )
        scanner = PortScanner(config)
        report = asyncio.run(scanner.scan())
        state.set_report(report)
        return HTTPStatus.OK, report.to_dict()
    except PermissionError as exc:
        return HTTPStatus.FORBIDDEN, {"error": str(exc)}
    except (ValueError, TypeError) as exc:
        return HTTPStatus.BAD_REQUEST, {"error": str(exc)}


def resolve_route(raw_path: str) -> str:
    """Resolve direct or Vercel-rewritten request paths to logical route names."""
    parsed = urlparse(raw_path)
    route_param = parse_qs(parsed.query).get("route", [None])[0]
    if route_param == "report" or parsed.path == "/api/report":
        return "report"
    if route_param == "scan" or parsed.path == "/api/scan":
        return "scan"
    if route_param == "export-json" or parsed.path == "/api/export/json":
        return "export-json"
    if route_param == "export-csv" or parsed.path == "/api/export/csv":
        return "export-csv"
    if parsed.path in ("/", "/api/index"):
        return "home"
    return "not-found"


def _send_bytes(
    req_handler: BaseHTTPRequestHandler,
    status: int,
    content_type: str,
    body: bytes,
    extra_headers: dict[str, str] | None = None,
) -> None:
    req_handler.send_response(status)
    req_handler.send_header("Content-Type", content_type)
    req_handler.send_header("Content-Length", str(len(body)))
    if extra_headers:
        for key, value in extra_headers.items():
            req_handler.send_header(key, value)
    req_handler.end_headers()
    req_handler.wfile.write(body)


def handle_get(req_handler: BaseHTTPRequestHandler, state: DashboardState) -> None:
    """Handle GET requests for the dashboard HTML, JSON report, and exports."""
    route = resolve_route(req_handler.path)
    if route == "home":
        html_bytes = render_dashboard_html().encode("utf-8")
        _send_bytes(req_handler, HTTPStatus.OK, "text/html; charset=utf-8", html_bytes)
        return

    report = state.get_report()
    if route == "report":
        payload = {"report": report.to_dict() if report else None}
        _send_bytes(
            req_handler,
            HTTPStatus.OK,
            "application/json; charset=utf-8",
            json.dumps(payload).encode("utf-8"),
        )
        return

    if route == "export-json":
        if report is None:
            _send_bytes(
                req_handler,
                HTTPStatus.NOT_FOUND,
                "application/json; charset=utf-8",
                b'{"error": "No scan report available yet."}',
            )
            return
        _send_bytes(
            req_handler,
            HTTPStatus.OK,
            "application/json; charset=utf-8",
            report_to_json(report).encode("utf-8"),
            {"Content-Disposition": 'attachment; filename="scan_report.json"'},
        )
        return

    if route == "export-csv":
        if report is None:
            _send_bytes(
                req_handler,
                HTTPStatus.NOT_FOUND,
                "application/json; charset=utf-8",
                b'{"error": "No scan report available yet."}',
            )
            return
        _send_bytes(
            req_handler,
            HTTPStatus.OK,
            "text/csv; charset=utf-8",
            report_to_csv(report).encode("utf-8"),
            {"Content-Disposition": 'attachment; filename="scan_report.csv"'},
        )
        return

    _send_bytes(req_handler, HTTPStatus.NOT_FOUND, "application/json; charset=utf-8", b'{"error": "Not found"}')


def handle_post(req_handler: BaseHTTPRequestHandler, state: DashboardState) -> None:
    """Handle POST requests for executing dashboard scans."""
    if resolve_route(req_handler.path) != "scan":
        _send_bytes(req_handler, HTTPStatus.NOT_FOUND, "application/json; charset=utf-8", b'{"error": "Not found"}')
        return

    length = int(req_handler.headers.get("Content-Length", "0"))
    raw_body = req_handler.rfile.read(length) if length > 0 else b"{}"
    try:
        payload = json.loads(raw_body.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("JSON body must be an object.")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        _send_bytes(
            req_handler,
            HTTPStatus.BAD_REQUEST,
            "application/json; charset=utf-8",
            json.dumps({"error": f"Invalid JSON payload: {exc}"}).encode("utf-8"),
        )
        return

    status, response_data = execute_dashboard_scan(payload, state)
    _send_bytes(
        req_handler,
        status,
        "application/json; charset=utf-8",
        json.dumps(response_data).encode("utf-8"),
    )


def make_handler(state: DashboardState) -> type[BaseHTTPRequestHandler]:
    """Create a request handler bound to a shared DashboardState instance."""

    class DashboardHandler(BaseHTTPRequestHandler):
        @staticmethod
        def _resolve_route(raw_path: str) -> str:
            return resolve_route(raw_path)

        def do_GET(self) -> None:
            handle_get(self, state)

        def do_POST(self) -> None:
            handle_post(self, state)

        def log_message(self, format: str, *args: Any) -> None:
            return

    return DashboardHandler


def serve_dashboard(
    initial_report: ScanReport | None = None,
    port: int = 8765,
) -> None:
    """Start the local-only dashboard HTTP server on 127.0.0.1."""
    state = DashboardState(initial_report=initial_report)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state))
    print(f"Web dashboard running at http://127.0.0.1:{port} (Press Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down web dashboard.")
    finally:
        server.server_close()


if __name__ == "__main__":
    print(AUTHORIZATION_NOTICE)
    print()
    serve_dashboard()
