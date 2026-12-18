"""Vercel Python serverless entrypoint serving the TCP Port Scanner web dashboard."""

from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.dashboard import DashboardState, handle_get, handle_post

_state = DashboardState()


class handler(BaseHTTPRequestHandler):
    """Vercel serverless HTTP handler exporting `handler` directly."""

    def do_GET(self) -> None:
        handle_get(self, _state)

    def do_POST(self) -> None:
        handle_post(self, _state)

    def log_message(self, format: str, *args: Any) -> None:
        return
