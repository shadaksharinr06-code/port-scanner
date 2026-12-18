"""Port specification parsing, service name lookup, and banner sanitization."""

from __future__ import annotations

import re
import socket

MIN_PORT = 1
MAX_PORT = 65535

COMMON_PORTS: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcps",
    68: "dhcpc",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    179: "bgp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    515: "printer",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1433: "mssql",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    3000: "http-dev",
    3306: "mysql",
    3389: "rdp",
    3690: "svn",
    4369: "epmd",
    5000: "upnp/http",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    6379: "redis",
    6443: "kubernetes-api",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-proxy",
    8081: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
    9000: "cslistener",
    9090: "prometheus/zeus",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

DEFAULT_PORTS: tuple[int, ...] = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    143,
    443,
    445,
    587,
    993,
    995,
    1433,
    3306,
    3389,
    5432,
    5900,
    6379,
    8000,
    8080,
    8443,
)

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-_]")
_WHITESPACE_RE = re.compile(r"\s+")


def get_service_name(port: int) -> str:
    """Resolve a TCP port number to a human-readable service name."""
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def parse_ports(spec: str) -> tuple[int, ...]:
    """Parse a port specification ('80', '22,80,443', '1-1024', or mixed) into sorted unique ports."""
    if not spec or not spec.strip():
        raise ValueError("Port specification cannot be empty.")

    ports: set[int] = set()
    tokens = [token.strip() for token in spec.split(",")]
    for token in tokens:
        if not token:
            raise ValueError(f"Empty port token in specification: {spec!r}")
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
                raise ValueError(f"Invalid port range: {token!r}")
            try:
                start = int(parts[0].strip())
                end = int(parts[1].strip())
            except ValueError as exc:
                raise ValueError(f"Port range bounds must be integers: {token!r}") from exc
            if start < MIN_PORT or end > MAX_PORT:
                raise ValueError(f"Port range {start}-{end} must be within {MIN_PORT}-{MAX_PORT}.")
            if start > end:
                raise ValueError(f"Invalid port range {start}-{end}: start exceeds end.")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(token)
            except ValueError as exc:
                raise ValueError(f"Invalid port number: {token!r}") from exc
            if port < MIN_PORT or port > MAX_PORT:
                raise ValueError(f"Port {port} must be within {MIN_PORT}-{MAX_PORT}.")
            ports.add(port)

    return tuple(sorted(ports))


def sanitize_banner(raw: bytes, max_len: int = 120) -> str:
    """Decode, strip ANSI/control characters, normalize whitespace, and safely truncate a banner."""
    if not raw:
        return ""

    text = raw.decode("utf-8", errors="replace")
    text = _ANSI_ESCAPE_RE.sub("", text)

    cleaned_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            cleaned_chars.append(" ")
        elif code < 32 or code == 127:
            cleaned_chars.append(".")
        else:
            cleaned_chars.append(ch)

    normalized = _WHITESPACE_RE.sub(" ", "".join(cleaned_chars)).strip()
    if max_len <= 0:
        return ""
    if len(normalized) <= max_len:
        return normalized
    if max_len <= 3:
        return normalized[:max_len]
    return f"{normalized[: max_len - 3].rstrip()}..."
