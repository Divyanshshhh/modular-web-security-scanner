from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from ..context import ScanContext
from ..models import Finding, Severity

CATEGORY = "Cryptography"
EXPIRY_WARNING_DAYS = 30


def days_until_expiry(not_after: str, now: datetime | None = None) -> int:
    """Days left on a certificate. `not_after` is the 'notAfter' string from getpeercert()."""
    now_ts = (now or datetime.now(timezone.utc)).timestamp()
    return int((ssl.cert_time_to_seconds(not_after) - now_ts) // 86400)


def certificate_findings(url: str, not_after: str, now: datetime | None = None) -> list[Finding]:
    days = days_until_expiry(not_after, now)
    if days < 0:
        return [Finding(CATEGORY, "TLS certificate has expired", Severity.HIGH, url,
                        f"The certificate expired {abs(days)} day(s) ago.",
                        "Renew the certificate immediately.")]  # fmt: skip
    if days < EXPIRY_WARNING_DAYS:
        return [Finding(CATEGORY, "TLS certificate expires soon", Severity.MEDIUM, url,
                        f"The certificate expires in {days} day(s).",
                        "Renew the certificate or enable automatic renewal.")]  # fmt: skip
    return []


def check_certificate(ctx: ScanContext) -> list[Finding]:
    parsed = urlparse(ctx.target)
    host, port = parsed.hostname, parsed.port or 443
    try:
        with socket.create_connection((host, port), timeout=ctx.client.timeout) as sock:
            context = ssl.create_default_context()
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return certificate_findings(ctx.target, tls.getpeercert()["notAfter"])
    except ssl.SSLCertVerificationError as exc:
        return [Finding(CATEGORY, "TLS certificate failed verification", Severity.HIGH, ctx.target,
                        f"Verification error: {exc.verify_message}",
                        "Install a valid certificate from a trusted authority that matches the hostname.",
                        "OWASP A02:2021 Cryptographic Failures")]  # fmt: skip
    except (ssl.SSLError, OSError) as exc:
        return [Finding(CATEGORY, "Could not complete TLS handshake", Severity.INFO, ctx.target,
                        f"{type(exc).__name__}: {str(exc)[:200]}")]  # fmt: skip


def check_http_redirect(ctx: ScanContext) -> list[Finding]:
    parsed = urlparse(ctx.target)
    if parsed.port not in (None, 443):
        return []
    http_url = f"http://{parsed.hostname}/"
    try:
        res = ctx.client.get(http_url, allow_redirects=False)
    except requests.RequestException:
        return []  # port 80 closed: nothing to redirect
    location = res.headers.get("Location", "")
    if 300 <= res.status_code < 400 and location.startswith("https://"):
        return []
    return [Finding(CATEGORY, "HTTP is not redirected to HTTPS", Severity.MEDIUM, http_url,
                    f"Plain HTTP answered with status {res.status_code} instead of redirecting to HTTPS.",
                    "Redirect all HTTP traffic to HTTPS.",
                    "OWASP A02:2021 Cryptographic Failures")]  # fmt: skip


def run(ctx: ScanContext) -> list[Finding]:
    if urlparse(ctx.target).scheme != "https":
        return []
    return check_certificate(ctx) + check_http_redirect(ctx)
