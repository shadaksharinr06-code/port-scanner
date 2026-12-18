"""Vercel Python serverless entrypoint serving the TCP Port Scanner web dashboard."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.dashboard import DashboardState, make_handler

_state = DashboardState()
handler = make_handler(_state)
