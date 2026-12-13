from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import urlparse

import requests

from ..context import ScanContext
from ..models import Finding, Severity

CATEGORY = "Misconfiguration"
OWASP = "OWASP A05:2021 Security Misconfiguration"
HSTS_MIN_SECONDS = 15_552_000  # 180 days


def evaluate_headers(url: str, headers: Mapping[str, str], is_https: bool) -> list[Finding]:
    """Pure function: turn a set of response headers into findings."""
    h = {k.lower(): v for k, v in headers.items()}
    out: list[Finding] = []

    def add(title: str, severity: Severity, description: str, recommendation: str) -> None:
        out.append(Finding(CATEGORY, title, severity, url, description, recommendation, OWASP))

    csp = h.get("content-security-policy")
    if not csp:
        add("Missing Content-Security-Policy header", Severity.MEDIUM,
            "No CSP is set, so the browser cannot limit where scripts and other content load from.",
            "Add a Content-Security-Policy header, for example: default-src 'self'.")  # fmt: skip
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        add("Weak Content-Security-Policy", Severity.LOW,
            "The policy allows 'unsafe-inline' or 'unsafe-eval', which weakens XSS protection.",
            "Remove 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes for needed scripts.")  # fmt: skip

    if is_https:
        hsts = h.get("strict-transport-security")
        if not hsts:
            add("Missing Strict-Transport-Security header", Severity.MEDIUM,
                "Browsers are not told to always use HTTPS for this site.",
                "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.")  # fmt: skip
        else:
            match = re.search(r"max-age=(\d+)", hsts, re.I)
            if not match or int(match.group(1)) < HSTS_MIN_SECONDS:
                add("Weak Strict-Transport-Security max-age", Severity.LOW,
                    "HSTS is set but lasts less than 180 days.",
                    "Use a max-age of at least 31536000 (one year).")  # fmt: skip

    has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if "x-frame-options" not in h and not has_frame_ancestors:
        add("Missing clickjacking protection", Severity.LOW,
            "Neither X-Frame-Options nor CSP frame-ancestors is set, so other sites can embed this page.",
            "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.")  # fmt: skip

    if h.get("x-content-type-options", "").strip().lower() != "nosniff":
        add("Missing X-Content-Type-Options: nosniff", Severity.LOW,
            "Browsers may guess content types, which can turn uploads into executable content.",
            "Add X-Content-Type-Options: nosniff.")  # fmt: skip

    if "referrer-policy" not in h:
        add("Missing Referrer-Policy header", Severity.INFO,
            "Full page URLs may be sent to other sites in the Referer header.",
            "Add Referrer-Policy: strict-origin-when-cross-origin.")  # fmt: skip

    if "permissions-policy" not in h:
        add("Missing Permissions-Policy header", Severity.INFO,
            "Browser features such as camera and location are not explicitly restricted.",
            "Add a Permissions-Policy header that disables features the site does not use.")  # fmt: skip

    server = h.get("server", "")
    if re.search(r"\d+\.\d+", server):
        add("Server version disclosed", Severity.LOW,
            f"The Server header reveals a software version: {server[:80]}.",
            "Hide version numbers in the Server header.")  # fmt: skip
    if "x-powered-by" in h:
        add("Technology disclosed in X-Powered-By", Severity.LOW,
            f"The X-Powered-By header reveals: {h['x-powered-by'][:80]}.",
            "Remove the X-Powered-By header.")  # fmt: skip
    return out


def run(ctx: ScanContext) -> list[Finding]:
    try:
        res = ctx.homepage()
    except requests.RequestException as exc:
        return [Finding("Connection", "Target unreachable", Severity.INFO, ctx.target, str(exc)[:300])]
    return evaluate_headers(ctx.target, res.headers, urlparse(res.url).scheme == "https")
