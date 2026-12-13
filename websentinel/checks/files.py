from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass

import requests

from ..context import ScanContext
from ..models import Finding, Severity
from ..scope import origin

ENV_LINE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S+", re.M)
READ_LIMIT = 64 * 1024


def _is_html(res) -> bool:
    return "html" in res.headers.get("Content-Type", "").lower()


@dataclass(frozen=True)
class Candidate:
    path: str
    label: str
    severity: Severity
    looks_real: Callable[[requests.Response], bool]
    advice: str


REMOVE = "Remove the file from the web root or block access to it, and rotate any secrets it held."

CANDIDATES = [
    Candidate("/.env", "Environment file", Severity.HIGH,
              lambda r: not _is_html(r) and bool(ENV_LINE.search(r.text)), REMOVE),
    Candidate("/.git/config", "Git repository config", Severity.HIGH,
              lambda r: not _is_html(r) and "[core]" in r.text, REMOVE),
    Candidate("/.git/HEAD", "Git HEAD reference", Severity.HIGH,
              lambda r: r.text.startswith("ref:"), REMOVE),
    Candidate("/backup.zip", "Backup archive", Severity.HIGH,
              lambda r: r.content[:4] == b"PK\x03\x04", REMOVE),
    Candidate("/backup.sql", "Database dump", Severity.HIGH,
              lambda r: not _is_html(r)
              and bool(re.search(r"\b(CREATE TABLE|INSERT INTO)\b", r.text, re.I)), REMOVE),
    Candidate("/config.php.bak", "PHP config backup", Severity.HIGH,
              lambda r: "<?php" in r.text, REMOVE),
    Candidate("/phpinfo.php", "phpinfo() page", Severity.MEDIUM,
              lambda r: "phpinfo()" in r.text or "PHP Version" in r.text, REMOVE),
    Candidate("/server-status", "Apache status page", Severity.MEDIUM,
              lambda r: "Apache Server Status" in r.text,
              "Restrict /server-status to trusted IP addresses."),
    Candidate("/.DS_Store", "macOS folder metadata", Severity.LOW,
              lambda r: r.content[:8] == b"\x00\x00\x00\x01Bud1", REMOVE),
    Candidate("/robots.txt", "robots.txt", Severity.INFO,
              lambda r: not _is_html(r) and "user-agent" in r.text.lower(),
              "Make sure robots.txt does not list paths you consider secret."),
]  # fmt: skip


def _fingerprint(res) -> str:
    return hashlib.sha1(res.content[:2000]).hexdigest()  # noqa: S324 (not security use)


def _soft_404_fingerprint(ctx: ScanContext, base: str) -> str | None:
    """If the site answers 200 for pages that do not exist, remember what that page looks like."""
    try:
        res = ctx.client.get(f"{base}/{secrets.token_hex(8)}-wsent", allow_redirects=False)
    except requests.RequestException:
        return None
    return _fingerprint(res) if res.status_code == 200 else None


def run(ctx: ScanContext) -> list[Finding]:
    base = origin(ctx.target)
    soft_404 = _soft_404_fingerprint(ctx, base)
    findings = []
    for cand in CANDIDATES:
        url = base + cand.path
        try:
            res = ctx.client.get(url, allow_redirects=False, max_bytes=READ_LIMIT)
        except requests.RequestException:
            continue
        if res.status_code != 200 or not res.content:
            continue
        if soft_404 and _fingerprint(res) == soft_404:
            continue  # the site's generic "not found" page served with 200
        if not cand.looks_real(res):
            continue
        findings.append(
            Finding(
                "Information Disclosure",
                f"Exposed file: {cand.path}",
                cand.severity,
                url,
                f"{cand.label} is publicly accessible (HTTP 200) and its content looks genuine "
                f"({len(res.content)} bytes read; contents are never stored or reported).",
                cand.advice,
                "OWASP A05:2021 Security Misconfiguration",
            )
        )
    return findings
