"""Data models for the TCP port scanner."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class PortState(str, Enum):
    """Classification of a scanned TCP port."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


class TargetScope(str, Enum):
    """Network scope of the resolved target IP address."""

    LOOPBACK = "loopback"
    PRIVATE = "private"
    EXTERNAL = "external"


@dataclass(frozen=True)
class ScanConfig:
    """Configuration options controlling a TCP port scan."""

    target: str = "127.0.0.1"
    ports: tuple[int, ...] = (21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 5432, 8000, 8080)
    timeout: float = 1.0
    concurrency: int = 100
    delay: float = 0.01
    grab_banner: bool = False
    banner_max_len: int = 120
    allow_external: bool = False


@dataclass(frozen=True)
class PortResult:
    """Result for a single probed TCP port."""

    port: int
    state: PortState
    service: str
    latency_ms: float
    reason: str
    banner: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the port result into a JSON-compatible dictionary."""
        return {
            "port": self.port,
            "state": self.state.value,
            "service": self.service,
            "latency_ms": round(self.latency_ms, 2),
            "reason": self.reason,
            "banner": self.banner,
        }


@dataclass(frozen=True)
class ScanSummary:
    """Aggregate counts and timing for a completed scan."""

    total_ports: int
    open_count: int
    closed_count: int
    filtered_count: int
    duration_seconds: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize the summary into a JSON-compatible dictionary."""
        data = asdict(self)
        data["duration_seconds"] = round(self.duration_seconds, 3)
        return data


@dataclass(frozen=True)
class ScanReport:
    """Complete scan report including target metadata, summary, and port results."""

    target: str
    resolved_ip: str
    scope: TargetScope
    started_at: str
    finished_at: str
    config: dict[str, Any]
    summary: ScanSummary
    results: list[PortResult]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the entire scan report into a JSON-compatible dictionary."""
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "scope": self.scope.value,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "config": self.config,
            "summary": self.summary.to_dict(),
            "results": [result.to_dict() for result in self.results],
        }
