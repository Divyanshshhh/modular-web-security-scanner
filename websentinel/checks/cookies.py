from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

import requests

from ..context import ScanContext
from ..models import Finding, Severity

SESSION_HINTS = ("sess", "sid", "token", "auth", "jwt", "login")
OWASP = "OWASP A05:2021 Security Misconfiguration"


@dataclass(frozen=True)
class CookieInfo:
    name: str
    secure: bool
    httponly: bool
    samesite: str | None


def cookie_infos(jar) -> list[CookieInfo]:
    infos = []
    for cookie in jar:
        attrs = {k.lower(): v for k, v in getattr(cookie, "_rest", {}).items()}
        infos.append(
            CookieInfo(
                name=cookie.name,
                secure=bool(cookie.secure),
                httponly="httponly" in attrs,
                samesite=attrs.get("samesite"),
            )
        )
    return infos


def evaluate_cookies(url: str, cookies: Iterable[CookieInfo], is_https: bool) -> list[Finding]:
    findings = []
    for c in cookies:
        sensitive = any(hint in c.name.lower() for hint in SESSION_HINTS)
        weight = Severity.MEDIUM if sensitive else Severity.LOW
        kind = "session-like cookie" if sensitive else "cookie"

        def add(title: str, severity: Severity, why: str, fix: str, c=c) -> None:
            findings.append(Finding("Cookies", f"{title}: {c.name}", severity, url, why, fix, OWASP))

        if is_https and not c.secure:
            add("Cookie missing Secure flag", weight,
                f"The {kind} can be sent over unencrypted HTTP.", "Set the Secure attribute.")  # fmt: skip
        if not c.httponly:
            add("Cookie missing HttpOnly flag", weight,
                f"JavaScript can read this {kind}, so an XSS bug could steal it.",
                "Set the HttpOnly attribute.")  # fmt: skip
        if not c.samesite:
            add("Cookie missing SameSite attribute", Severity.LOW,
                "Without SameSite the cookie is sent on cross-site requests, which helps CSRF.",
                "Set SameSite=Lax or SameSite=Strict.")  # fmt: skip
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    try:
        res = ctx.homepage()
    except requests.RequestException:
        return []
    is_https = res.url.lower().startswith("https://")
    return evaluate_cookies(ctx.target, cookie_infos(ctx.client.session.cookies), is_https)
