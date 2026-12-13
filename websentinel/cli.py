from __future__ import annotations

import argparse
import logging
import sys
import time
from datetime import datetime, timezone

from . import __version__
from .checks import CHECKS
from .checks.ports import DEFAULT_PORTS, parse_ports
from .context import ScanContext
from .http import Client
from .models import Finding, Severity
from .reporters import counts, write_report
from .scope import normalize_url

WARNING = (
    "WebSentinel sends real requests to the target (file probes, form inputs, port checks).\n"
    "Only scan systems you own or have written permission to test."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="websentinel", description="Modular, permission-first web security scanner."
    )
    p.add_argument("-u", "--url", required=True, help="target, e.g. https://example.com")
    p.add_argument("-o", "--output", default="scan_report.md",
                   help="report file; use .json for JSON, anything else for Markdown")  # fmt: skip
    p.add_argument("--ports", nargs="?", const="common", metavar="LIST",
                   help="scan TCP ports: no value = common ports, or e.g. 22,80,8000-8010")  # fmt: skip
    p.add_argument("--max-pages", type=int, default=10, help="pages to crawl (default 10)")
    p.add_argument("--timeout", type=float, default=5.0, help="seconds per request (default 5)")
    p.add_argument("--delay", type=float, default=0.1, help="seconds between requests (default 0.1)")
    p.add_argument("--allow-post", action="store_true",
                   help="also test POST forms (they may change data on the target)")  # fmt: skip
    p.add_argument("--ignore-robots", action="store_true", help="crawl pages robots.txt disallows")
    p.add_argument("--fail-on", metavar="LEVEL", choices=[s.name.lower() for s in Severity],
                   help="exit with code 1 if a finding is at or above: info, low, medium, high")  # fmt: skip
    p.add_argument("--yes-i-have-permission", action="store_true",
                   help="confirm you are authorized to scan the target (skips the prompt)")  # fmt: skip
    p.add_argument("-v", "--verbose", action="store_true", help="show debug logging")
    p.add_argument("--version", action="version", version=f"WebSentinel {__version__}")
    return p


def confirm_permission(args: argparse.Namespace) -> bool:
    if args.yes_i_have_permission:
        return True
    if not sys.stdin.isatty():
        print(f"[!] {WARNING}\n[!] Re-run with --yes-i-have-permission to confirm.", file=sys.stderr)
        return False
    print(f"[!] {WARNING}")
    return input("Type 'yes' to confirm you are authorized to scan this target: ").strip() == "yes"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING, format="%(levelname)s %(message)s"
    )

    try:
        target = normalize_url(args.url)
        ports = None
        if args.ports:
            ports = DEFAULT_PORTS if args.ports == "common" else parse_ports(args.ports)
    except ValueError as exc:
        parser.error(str(exc))

    if not confirm_permission(args):
        print("Scan cancelled.", file=sys.stderr)
        return 2

    ctx = ScanContext(
        target=target,
        client=Client(timeout=args.timeout, delay=args.delay),
        allow_post=args.allow_post,
        max_pages=args.max_pages,
        respect_robots=not args.ignore_robots,
        ports=ports,
    )
    print(f"\n[*] WebSentinel {__version__} scanning {target}\n{'=' * 60}")
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    findings: list[Finding] = []
    for number, check in enumerate(CHECKS, 1):
        label = f"[{number}/{len(CHECKS)}] {check.name}"
        if not check.enabled(ctx):
            print(f"{label}... skipped ({check.skip_hint})")
            continue
        print(f"{label}...")
        try:
            findings.extend(check.run(ctx))
        except Exception as exc:  # one broken check must not stop the scan
            logging.getLogger(__name__).exception("check failed")
            print(f"      [!] check failed: {type(exc).__name__}: {exc}")

    write_report(args.output, target, findings, started, time.monotonic() - t0)
    print("=" * 60)
    print("[+] Scan complete. " + " | ".join(f"{k}: {v}" for k, v in counts(findings).items()))
    print(f"[+] Report saved to {args.output}\n")

    if args.fail_on:
        threshold = Severity.parse(args.fail_on)
        if any(f.severity >= threshold for f in findings):
            return 1
    return 0
