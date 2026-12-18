"""Unit tests for the asyncio TCP port scanner using mocked sockets."""

from __future__ import annotations

import asyncio
import errno
import socket
import time
import unittest
from unittest.mock import patch

from src.guardrails import ResolvedTarget
from src.models import PortState, ScanConfig, TargetScope
from src.scanner import PortScanner


class FakeReader:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)

    async def read(self, _n: int) -> bytes:
        if not self._chunks:
            return b""
        return self._chunks.pop(0)


class FakeWriter:
    def __init__(self) -> None:
        self.written: list[bytes] = []
        self.closed = False
        self.waited_closed = False

    def write(self, data: bytes) -> None:
        self.written.append(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        self.waited_closed = True


class TestPortScanner(unittest.IsolatedAsyncioTestCase):
    async def test_classifies_open_closed_and_filtered_ports(self) -> None:
        writers: list[FakeWriter] = []

        async def mock_connector(host: str, port: int):
            self.assertEqual(host, "127.0.0.1")
            if port == 22:
                writer = FakeWriter()
                writers.append(writer)
                return FakeReader([b"SSH-2.0-TestBanner\r\n"]), writer
            if port == 80:
                raise ConnectionRefusedError("Connection refused")
            if port == 443:
                raise asyncio.TimeoutError()
            if port == 8080:
                raise OSError(errno.EHOSTUNREACH, "No route to host")
            raise AssertionError(f"Unexpected port: {port}")

        config = ScanConfig(
            target="127.0.0.1",
            ports=(22, 80, 443, 8080),
            timeout=0.5,
            concurrency=4,
            delay=0.0,
            grab_banner=True,
        )
        scanner = PortScanner(config, connector=mock_connector)
        resolved = ResolvedTarget("127.0.0.1", "127.0.0.1", TargetScope.LOOPBACK, socket.AF_INET)

        report = await scanner.scan(resolved=resolved)

        self.assertEqual(report.summary.total_ports, 4)
        self.assertEqual(report.summary.open_count, 1)
        self.assertEqual(report.summary.closed_count, 1)
        self.assertEqual(report.summary.filtered_count, 2)

        by_port = {r.port: r for r in report.results}
        self.assertEqual(by_port[22].state, PortState.OPEN)
        self.assertEqual(by_port[22].service, "ssh")
        self.assertEqual(by_port[22].reason, "syn-ack")
        self.assertEqual(by_port[22].banner, "SSH-2.0-TestBanner")
        self.assertTrue(writers[0].closed)
        self.assertTrue(writers[0].waited_closed)

        self.assertEqual(by_port[80].state, PortState.CLOSED)
        self.assertEqual(by_port[80].reason, "rst")

        self.assertEqual(by_port[443].state, PortState.FILTERED)
        self.assertEqual(by_port[443].reason, "timeout")

        self.assertEqual(by_port[8080].state, PortState.FILTERED)
        self.assertEqual(by_port[8080].reason, "unreachable")

    async def test_http_banner_probe_and_truncation(self) -> None:
        writer = FakeWriter()
        reader = FakeReader([b"", b"HTTP/1.1 200 OK\r\nServer: LocalTestServer/1.2.3\r\n\r\n"])

        async def mock_connector(_host: str, _port: int):
            return reader, writer

        config = ScanConfig(
            target="127.0.0.1",
            ports=(80,),
            timeout=0.5,
            concurrency=1,
            delay=0.0,
            grab_banner=True,
            banner_max_len=24,
        )
        scanner = PortScanner(config, connector=mock_connector)
        resolved = ResolvedTarget("127.0.0.1", "127.0.0.1", TargetScope.LOOPBACK, socket.AF_INET)

        report = await scanner.scan(resolved=resolved)
        result = report.results[0]

        self.assertEqual(result.state, PortState.OPEN)
        self.assertTrue(writer.written[0].startswith(b"HEAD / HTTP/1.0"))
        self.assertIsNotNone(result.banner)
        self.assertEqual(len(result.banner or ""), 24)
        self.assertTrue((result.banner or "").endswith("..."))

    async def test_respects_concurrency_limit(self) -> None:
        active = 0
        max_active = 0

        async def mock_connector(_host: str, _port: int):
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            try:
                await asyncio.sleep(0.02)
                raise ConnectionRefusedError()
            finally:
                active -= 1

        config = ScanConfig(
            target="127.0.0.1",
            ports=tuple(range(8000, 8010)),
            timeout=0.5,
            concurrency=3,
            delay=0.0,
        )
        scanner = PortScanner(config, connector=mock_connector)
        resolved = ResolvedTarget("127.0.0.1", "127.0.0.1", TargetScope.LOOPBACK, socket.AF_INET)

        await scanner.scan(resolved=resolved)
        self.assertLessEqual(max_active, 3)

    async def test_polite_delay_paces_probe_starts(self) -> None:
        async def mock_connector(_host: str, _port: int):
            raise ConnectionRefusedError()

        config = ScanConfig(
            target="127.0.0.1",
            ports=(8001, 8002, 8003, 8004),
            timeout=0.5,
            concurrency=4,
            delay=0.02,
        )
        scanner = PortScanner(config, connector=mock_connector)
        resolved = ResolvedTarget("127.0.0.1", "127.0.0.1", TargetScope.LOOPBACK, socket.AF_INET)

        start = time.perf_counter()
        await scanner.scan(resolved=resolved)
        elapsed = time.perf_counter() - start
        self.assertGreaterEqual(elapsed, 0.045)

    async def test_blocks_external_target_unless_allowed(self) -> None:
        async def mock_connector(_host: str, _port: int):
            raise AssertionError("Connector should not be called when guardrails block target")

        config = ScanConfig(target="example.com", ports=(80,), allow_external=False)
        scanner = PortScanner(config, connector=mock_connector)
        external = ResolvedTarget("example.com", "93.184.216.34", TargetScope.EXTERNAL, socket.AF_INET)

        with patch("src.scanner.resolve_target", return_value=external):
            with self.assertRaises(PermissionError):
                await scanner.scan()


if __name__ == "__main__":
    unittest.main()
