"""Ethical guardrails, target resolution, and network scope enforcement."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

from src.models import TargetScope

AUTHORIZATION_NOTICE = (
    "AUTHORIZED USE ONLY: This TCP port scanner is for educational coursework and\n"
    "authorized network diagnostics. Only scan systems you own or have explicit\n"
    "written permission to test. Unauthorized port scanning may violate institutional\n"
    "policies or applicable laws."
)


@dataclass(frozen=True)
class ResolvedTarget:
    """Resolved target host metadata used for guardrail checks and scanning."""

    target: str
    resolved_ip: str
    scope: TargetScope
    family: int


def classify_ip(ip_str: str) -> TargetScope:
    """Classify an IP address into loopback, private/lab, or external scope."""
    ip_obj = ipaddress.ip_address(ip_str)
    # Check loopback before is_private because Python's ipaddress considers 127.0.0.0/8 private too.
    if ip_obj.is_loopback:
        return TargetScope.LOOPBACK
    if ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_reserved:
        return TargetScope.PRIVATE
    return TargetScope.EXTERNAL


def resolve_target(target: str) -> ResolvedTarget:
    """Resolve a hostname or IP address and classify its network scope."""
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target hostname or IP address cannot be empty.")

    try:
        addr_info = socket.getaddrinfo(cleaned, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve target {cleaned!r}: {exc}") from exc

    if not addr_info:
        raise ValueError(f"No stream socket addresses found for target {cleaned!r}.")

    # Prefer IPv4 when both IPv4 and IPv6 records are returned for predictable lab testing.
    chosen = next((entry for entry in addr_info if entry[0] == socket.AF_INET), addr_info[0])
    family = int(chosen[0])
    resolved_ip = str(chosen[4][0])
    scope = classify_ip(resolved_ip)

    return ResolvedTarget(
        target=cleaned,
        resolved_ip=resolved_ip,
        scope=scope,
        family=family,
    )


def check_target_authorization(
    resolved: ResolvedTarget,
    allow_external: bool = False,
) -> tuple[bool, str | None]:
    """Evaluate whether scanning the resolved target is permitted under default guardrails."""
    if resolved.scope == TargetScope.LOOPBACK:
        return True, None

    if resolved.scope == TargetScope.PRIVATE:
        return (
            True,
            f"Notice: {resolved.target} ({resolved.resolved_ip}) is a private/lab address. "
            "Proceed only if this host belongs to your authorized lab or local network.",
        )

    if not allow_external:
        return (
            False,
            f"Blocked by safety guardrail: {resolved.target} ({resolved.resolved_ip}) is an "
            "external/public IP address. Default mode restricts scans to localhost (127.0.0.1) "
            "and local lab targets. Pass --allow-external only if you have explicit permission "
            "to scan this target.",
        )

    return (
        True,
        f"Warning: External scanning enabled via --allow-external for "
        f"{resolved.target} ({resolved.resolved_ip}). Ensure you hold explicit authorization.",
    )
