"""Asynchronous TCP connect port scanner with concurrency limits and banner grabbing."""

from __future__ import annotations

import asyncio
import errno
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any

from src.guardrails import ResolvedTarget, check_target_authorization, resolve_target
from src.models import PortResult, PortState, ScanConfig, ScanReport, ScanSummary
from src.services import get_service_name, sanitize_banner

ConnectorFn = Callable[[str, int], Awaitable[tuple[Any, Any]]]
ProgressCallback = Callable[[PortResult, int, int], None]

HTTP_PROBE_PORTS: frozenset[int] = frozenset({80, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888})

_UNREACHABLE_ERRNOS: frozenset[int] = frozenset(
    code
    for code in (
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "ENETDOWN", None),
        getattr(errno, "EHOSTDOWN", None),
        10050,  # WSAENETDOWN
        10051,  # WSAENETUNREACH
        10064,  # WSAEHOSTDOWN
        10065,  # WSAEHOSTUNREACH
    )
    if code is not None
)

_TIMEOUT_ERRNOS: frozenset[int] = frozenset(
    code
    for code in (
        getattr(errno, "ETIMEDOUT", None),
        10060,  # WSAETIMEDOUT
    )
    if code is not None
)


class PortScanner:
    """Concurrent TCP connect scanner built on asyncio."""

    def __init__(
        self,
        config: ScanConfig,
        connector: ConnectorFn | None = None,
    ) -> None:
        self._validate_config(config)
        self.config = config
        self._connector = connector
        self._rate_lock: asyncio.Lock | None = None
        self._next_allowed_time: float = 0.0

    @staticmethod
    def _validate_config(config: ScanConfig) -> None:
        if config.timeout <= 0:
            raise ValueError("Timeout must be greater than 0 seconds.")
        if config.concurrency < 1:
            raise ValueError("Concurrency must be at least 1.")
        if config.delay < 0:
            raise ValueError("Delay cannot be negative.")
        if not config.ports:
            raise ValueError("At least one port must be specified.")

    async def _acquire_rate_slot(self) -> None:
        """Space out probe starts politely when delay > 0."""
        if self.config.delay <= 0:
            return
        if self._rate_lock is None:
            self._rate_lock = asyncio.Lock()

        async with self._rate_lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            if now < self._next_allowed_time:
                await asyncio.sleep(self._next_allowed_time - now)
                now = loop.time()
            self._next_allowed_time = now + self.config.delay

    async def _grab_banner(self, host: str, port: int, reader: Any, writer: Any) -> str | None:
        """Attempt a lightweight, truncated banner read from an open TCP socket."""
        read_timeout = min(self.config.timeout, 0.8)
        raw = b""
        try:
            raw = await asyncio.wait_for(reader.read(512), timeout=read_timeout)
        except (asyncio.TimeoutError, TimeoutError, OSError):
            raw = b""

        if not raw and port in HTTP_PROBE_PORTS:
            try:
                probe = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
                writer.write(probe)
                await asyncio.wait_for(writer.drain(), timeout=read_timeout)
                raw = await asyncio.wait_for(reader.read(512), timeout=read_timeout)
            except (asyncio.TimeoutError, TimeoutError, OSError):
                raw = b""

        sanitized = sanitize_banner(raw, max_len=self.config.banner_max_len)
        return sanitized or None

    @staticmethod
    async def _close_writer(writer: Any) -> None:
        """Close an asyncio StreamWriter cleanly without raising on teardown errors."""
        if writer is None:
            return
        try:
            writer.close()
            wait_closed = getattr(writer, "wait_closed", None)
            if callable(wait_closed):
                await asyncio.wait_for(wait_closed(), timeout=0.25)
        except (asyncio.TimeoutError, TimeoutError, OSError):
            pass

    async def probe_port(self, host: str, port: int) -> PortResult:
        """Probe a single TCP port using a 3-way handshake connect attempt."""
        service = get_service_name(port)
        connect_fn = self._connector or asyncio.open_connection
        start = time.perf_counter()
        writer = None

        try:
            reader, writer = await asyncio.wait_for(
                connect_fn(host, port),
                timeout=self.config.timeout,
            )
            latency_ms = (time.perf_counter() - start) * 1000.0
            banner = None
            if self.config.grab_banner:
                banner = await self._grab_banner(host, port, reader, writer)
            return PortResult(
                port=port,
                state=PortState.OPEN,
                service=service,
                latency_ms=latency_ms,
                reason="syn-ack",
                banner=banner,
            )
        except ConnectionRefusedError:
            latency_ms = (time.perf_counter() - start) * 1000.0
            return PortResult(
                port=port,
                state=PortState.CLOSED,
                service=service,
                latency_ms=latency_ms,
                reason="rst",
            )
        except (asyncio.TimeoutError, TimeoutError):
            latency_ms = (time.perf_counter() - start) * 1000.0
            return PortResult(
                port=port,
                state=PortState.FILTERED,
                service=service,
                latency_ms=latency_ms,
                reason="timeout",
            )
        except OSError as exc:
            latency_ms = (time.perf_counter() - start) * 1000.0
            if exc.errno == getattr(errno, "ECONNREFUSED", None):
                return PortResult(
                    port=port,
                    state=PortState.CLOSED,
                    service=service,
                    latency_ms=latency_ms,
                    reason="rst",
                )
            if exc.errno in _UNREACHABLE_ERRNOS:
                reason = "unreachable"
            elif exc.errno in _TIMEOUT_ERRNOS:
                reason = "timeout"
            else:
                reason = f"os-error:{exc.errno}" if exc.errno else "os-error"
            return PortResult(
                port=port,
                state=PortState.FILTERED,
                service=service,
                latency_ms=latency_ms,
                reason=reason,
            )
        finally:
            await self._close_writer(writer)

    async def scan(
        self,
        resolved: ResolvedTarget | None = None,
        on_result: ProgressCallback | None = None,
    ) -> ScanReport:
        """Execute a concurrent scan across all configured ports and return a ScanReport."""
        target_info = resolved or resolve_target(self.config.target)
        allowed, message = check_target_authorization(
            target_info,
            allow_external=self.config.allow_external,
        )
        if not allowed:
            raise PermissionError(message or "Target scan blocked by ethical guardrails.")

        started_dt = datetime.now(timezone.utc)
        scan_start = time.perf_counter()

        semaphore = asyncio.Semaphore(self.config.concurrency)
        total = len(self.config.ports)
        completed = 0
        progress_lock = asyncio.Lock()

        async def _worker(port: int) -> PortResult:
            nonlocal completed
            async with semaphore:
                await self._acquire_rate_slot()
                result = await self.probe_port(target_info.resolved_ip, port)
                if on_result is not None:
                    async with progress_lock:
                        completed += 1
                        on_result(result, completed, total)
                return result

        tasks = [asyncio.create_task(_worker(port)) for port in self.config.ports]
        raw_results = await asyncio.gather(*tasks)
        results = sorted(raw_results, key=lambda item: item.port)

        duration = time.perf_counter() - scan_start
        finished_dt = datetime.now(timezone.utc)

        open_count = sum(1 for r in results if r.state == PortState.OPEN)
        closed_count = sum(1 for r in results if r.state == PortState.CLOSED)
        filtered_count = sum(1 for r in results if r.state == PortState.FILTERED)

        summary = ScanSummary(
            total_ports=total,
            open_count=open_count,
            closed_count=closed_count,
            filtered_count=filtered_count,
            duration_seconds=duration,
        )

        return ScanReport(
            target=target_info.target,
            resolved_ip=target_info.resolved_ip,
            scope=target_info.scope,
            started_at=started_dt.isoformat(),
            finished_at=finished_dt.isoformat(),
            config={
                "port_count": len(self.config.ports),
                "timeout": self.config.timeout,
                "concurrency": self.config.concurrency,
                "delay": self.config.delay,
                "grab_banner": self.config.grab_banner,
                "banner_max_len": self.config.banner_max_len,
                "allow_external": self.config.allow_external,
            },
            summary=summary,
            results=results,
        )
