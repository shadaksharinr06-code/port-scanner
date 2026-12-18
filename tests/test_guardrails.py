"""Unit tests for ethical guardrails and mocked target resolution."""

from __future__ import annotations

import socket
import unittest
from unittest.mock import patch

from src.guardrails import (
    ResolvedTarget,
    check_target_authorization,
    classify_ip,
    resolve_target,
)
from src.models import TargetScope


class TestClassifyIp(unittest.TestCase):
    def test_loopback_ips(self) -> None:
        self.assertEqual(classify_ip("127.0.0.1"), TargetScope.LOOPBACK)
        self.assertEqual(classify_ip("::1"), TargetScope.LOOPBACK)

    def test_private_ips(self) -> None:
        for ip in ("10.0.0.1", "172.16.5.10", "192.168.1.50", "169.254.10.2"):
            with self.subTest(ip=ip):
                self.assertEqual(classify_ip(ip), TargetScope.PRIVATE)

    def test_external_ips(self) -> None:
        for ip in ("8.8.8.8", "93.184.216.34", "1.1.1.1"):
            with self.subTest(ip=ip):
                self.assertEqual(classify_ip(ip), TargetScope.EXTERNAL)


class TestResolveTarget(unittest.TestCase):
    def test_prefers_ipv4_address_when_available(self) -> None:
        fake_records = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        with patch("src.guardrails.socket.getaddrinfo", return_value=fake_records):
            resolved = resolve_target("localhost")
        self.assertEqual(resolved.resolved_ip, "127.0.0.1")
        self.assertEqual(resolved.scope, TargetScope.LOOPBACK)

    def test_gaierror_raises_value_error(self) -> None:
        with patch("src.guardrails.socket.getaddrinfo", side_effect=socket.gaierror("DNS failed")):
            with self.assertRaises(ValueError):
                resolve_target("nonexistent.invalid")

    def test_empty_target_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            resolve_target("   ")


class TestCheckTargetAuthorization(unittest.TestCase):
    def test_loopback_allowed_without_warning(self) -> None:
        resolved = ResolvedTarget("localhost", "127.0.0.1", TargetScope.LOOPBACK, socket.AF_INET)
        allowed, message = check_target_authorization(resolved, allow_external=False)
        self.assertTrue(allowed)
        self.assertIsNone(message)

    def test_private_allowed_with_notice(self) -> None:
        resolved = ResolvedTarget("192.168.1.10", "192.168.1.10", TargetScope.PRIVATE, socket.AF_INET)
        allowed, message = check_target_authorization(resolved, allow_external=False)
        self.assertTrue(allowed)
        self.assertIsNotNone(message)
        self.assertIn("private/lab", message)

    def test_external_blocked_by_default(self) -> None:
        resolved = ResolvedTarget("example.com", "93.184.216.34", TargetScope.EXTERNAL, socket.AF_INET)
        allowed, message = check_target_authorization(resolved, allow_external=False)
        self.assertFalse(allowed)
        self.assertIsNotNone(message)
        self.assertIn("Blocked", message)

    def test_external_allowed_when_explicitly_permitted(self) -> None:
        resolved = ResolvedTarget("example.com", "93.184.216.34", TargetScope.EXTERNAL, socket.AF_INET)
        allowed, message = check_target_authorization(resolved, allow_external=True)
        self.assertTrue(allowed)
        self.assertIsNotNone(message)
        self.assertIn("--allow-external", message)


if __name__ == "__main__":
    unittest.main()
