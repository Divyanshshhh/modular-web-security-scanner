from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from ..context import ScanContext
from ..models import Finding, Severity

H, M, L, I = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO  # noqa: E741

KNOWN_PORTS = {
    21: ("FTP", H, "Unencrypted file transfer is reachable."),
    22: ("SSH", I, "Remote administration (SSH) is reachable."),
    23: ("Telnet", H, "Unencrypted remote login is reachable."),
    25: ("SMTP", L, "A mail server port is reachable."),
    80: ("HTTP", I, "Standard web port is open."),
    443: ("HTTPS", I, "Standard encrypted web port is open."),
    445: ("SMB", H, "Windows file sharing is exposed to the network."),
    3306: ("MySQL", H, "A database port is exposed directly."),
    3389: ("RDP", H, "Windows Remote Desktop is exposed."),
    5432: ("PostgreSQL", H, "A database port is exposed directly."),
    6379: ("Redis", H, "Redis is exposed; it is often unauthenticated by default."),
    8080: ("HTTP-Alt", L, "An alternative web or proxy port is open."),
    9200: ("Elasticsearch", H, "Elasticsearch is exposed directly."),
    11211: ("Memcached", H, "Memcached is exposed directly."),
    27017: ("MongoDB", H, "A database port is exposed directly."),
}  # fmt: skip

DEFAULT_PORTS = sorted(KNOWN_PORTS)
MAX_PORTS = 1024


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,8000-8010' into a sorted list. Raises ValueError on bad input."""
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        low, _, high = chunk.partition("-")
        start, end = int(low), int(high or low)
        if not (1 <= start <= end <= 65535):
            raise ValueError(f"Port range '{chunk}' is outside 1-65535.")
        ports.update(range(start, end + 1))
    if not ports:
        raise ValueError("No ports given.")
    if len(ports) > MAX_PORTS:
        raise ValueError(f"Too many ports ({len(ports)}); the limit is {MAX_PORTS}.")
    return sorted(ports)


def is_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_ports(host: str, ports: list[int], timeout: float = 1.0, workers: int = 25) -> list[Finding]:
    try:
        socket.getaddrinfo(host, None)
    except socket.gaierror:
        return [Finding("Network Exposure", "Host could not be resolved", Severity.INFO, host,
                        "DNS lookup failed, so ports were not scanned.")]  # fmt: skip
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: is_open(host, p, timeout), ports))
    findings = []
    for port, opened in zip(ports, results, strict=True):
        if not opened:
            continue
        service, severity, why = KNOWN_PORTS.get(port, ("Unknown", I, "A TCP port is open."))
        findings.append(
            Finding(
                "Network Exposure",
                f"Open port {port} ({service})",
                severity,
                f"{host}:{port}",
                why,
                "Close the port or restrict it with a firewall if it does not need to be public."
                if severity > I
                else "Confirm this service is meant to be reachable.",
                "OWASP A05:2021 Security Misconfiguration",
            )
        )
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    host = urlparse(ctx.target).hostname
    if not ctx.ports or not host:
        return []
    return scan_ports(host, ctx.ports, timeout=min(ctx.client.timeout, 2.0))
