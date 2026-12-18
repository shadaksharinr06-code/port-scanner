"""Unit tests for port parsing, service lookup, and banner sanitization."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from src.services import get_service_name, parse_ports, sanitize_banner


class TestParsePorts(unittest.TestCase):
    def test_single_port(self) -> None:
        self.assertEqual(parse_ports("80"), (80,))

    def test_comma_separated_ports_sorted_and_deduplicated(self) -> None:
        self.assertEqual(parse_ports("443, 22, 80, 22"), (22, 80, 443))

    def test_port_range(self) -> None:
        self.assertEqual(parse_ports("20-23"), (20, 21, 22, 23))

    def test_mixed_ports_and_ranges(self) -> None:
        self.assertEqual(parse_ports("443, 20-22, 80, 21"), (20, 21, 22, 80, 443))

    def test_invalid_port_specs_raise_value_error(self) -> None:
        invalid_specs = ["", "   ", "0", "65536", "100-50", "80-", "abc", "22,,80"]
        for spec in invalid_specs:
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    parse_ports(spec)


class TestGetServiceName(unittest.TestCase):
    def test_known_common_ports(self) -> None:
        self.assertEqual(get_service_name(22), "ssh")
        self.assertEqual(get_service_name(80), "http")
        self.assertEqual(get_service_name(3306), "mysql")

    def test_fallback_to_socket_getservbyport(self) -> None:
        with patch("src.services.socket.getservbyport", return_value="custom-svc") as mock_serv:
            self.assertEqual(get_service_name(49151), "custom-svc")
            mock_serv.assert_called_once_with(49151, "tcp")

    def test_unknown_service_when_oserror(self) -> None:
        with patch("src.services.socket.getservbyport", side_effect=OSError("not found")):
            self.assertEqual(get_service_name(49151), "unknown")


class TestSanitizeBanner(unittest.TestCase):
    def test_strips_ansi_and_normalizes_whitespace(self) -> None:
        raw = b"\x1b[32mSSH-2.0-OpenSSH_9.6\r\n\tWelcome\x00!\x1b[0m"
        self.assertEqual(sanitize_banner(raw, max_len=120), "SSH-2.0-OpenSSH_9.6 Welcome.!")

    def test_truncates_long_banners_safely(self) -> None:
        raw = b"A" * 50
        truncated = sanitize_banner(raw, max_len=20)
        self.assertEqual(len(truncated), 20)
        self.assertTrue(truncated.endswith("..."))


if __name__ == "__main__":
    unittest.main()
