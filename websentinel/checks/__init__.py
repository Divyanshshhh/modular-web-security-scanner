from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ..context import ScanContext
from ..models import Finding
from . import cookies, files, headers, ports, tls, xss


@dataclass(frozen=True)
class Check:
    name: str
    run: Callable[[ScanContext], list[Finding]]
    enabled: Callable[[ScanContext], bool] = lambda ctx: True
    skip_hint: str = ""


CHECKS = [
    Check("Auditing HTTP security headers", headers.run),
    Check("Checking TLS certificate and HTTPS redirect", tls.run),
    Check("Inspecting cookie flags", cookies.run),
    Check("Probing for exposed sensitive files", files.run),
    Check("Crawling and probing inputs for reflected XSS", xss.run),
    Check("Scanning TCP ports", ports.run, lambda ctx: bool(ctx.ports), "use --ports to enable"),
]
