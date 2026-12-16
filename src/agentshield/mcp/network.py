from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class UnsafeEndpoint(ValueError):
    """Raised when an MCP endpoint violates the endpoint security policy."""


_HARD_DENY_NETWORKS = tuple(ipaddress.ip_network(item) for item in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
    "::/128", "::1/128", "fe80::/10", "ff00::/8", "fc00::/7",
    "100.100.100.200/32",
))


_RFC1918 = tuple(ipaddress.ip_network(item) for item in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
))


def _is_hard_denied(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    candidate = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else address
    if candidate is None:
        candidate = address
    return any(candidate in network for network in _HARD_DENY_NETWORKS if candidate.version == network.version)


def validate_server_endpoint(url: str, *, allow_private: bool = False) -> str:
    """Validate HTTPS endpoint and reject local/metadata destinations.

    allow_private permits RFC1918 private IPv4 service addresses only, but never
    overrides hard-deny ranges. DNS is checked here only; the transport MUST
    pin the validated address and re-check at connection time to prevent DNS
    rebinding. This function is not a network proxy or egress firewall.
    """
    if not isinstance(url, str) or len(url) > 2048 or any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise UnsafeEndpoint("Endpoint URL must be a string no longer than 2048 characters")
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as exc:
        raise UnsafeEndpoint("Endpoint URL or port is malformed") from exc
    if parsed.scheme != "https" or not parsed.hostname:
        raise UnsafeEndpoint("MCP server endpoint must be an absolute HTTPS URL")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeEndpoint("Credentials in endpoint URLs are prohibited")
    if port is not None and not 1 <= port <= 65535:
        raise UnsafeEndpoint("Endpoint port is outside the valid range")
    host = parsed.hostname.lower().rstrip(".")
    if host in {"localhost", "metadata.google.internal", "instance-data.ec2.internal"}:
        raise UnsafeEndpoint("Local and cloud metadata hostnames are prohibited")
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addresses = {ipaddress.ip_address(item[4][0]) for item in socket.getaddrinfo(
                host, port or 443, type=socket.SOCK_STREAM
            )}
        except (OSError, ValueError) as exc:
            raise UnsafeEndpoint("Endpoint hostname could not be resolved") from exc
    if not addresses:
        raise UnsafeEndpoint("Endpoint resolved to no addresses")
    for address in addresses:
        if _is_hard_denied(address):
            raise UnsafeEndpoint("Endpoint resolves to a prohibited local, link-local, multicast or metadata address")
        if not address.is_global:
            private_v4 = isinstance(address, ipaddress.IPv4Address) and any(address in net for net in _RFC1918)
            if not (allow_private and private_v4):
                raise UnsafeEndpoint("Endpoint resolves to a non-public or reserved IP address")
    return url
