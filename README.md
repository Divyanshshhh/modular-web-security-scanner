<div align="center">

# WebSentinel

**A modular, permission-first web security scanner written in Python.**

[![CI](https://github.com/Divyanshshhh/modular-web-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Divyanshshhh/modular-web-security-scanner/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-58%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

</div>

WebSentinel audits a website for common security weaknesses and writes a prioritised report with a recommended fix for each issue. It is built around two ideas: **every check is a small, independent module**, and **the scanner must be safe to run**, so it asks for permission, avoids risky actions by default, and is tested against a local demo site instead of real servers.

> **Use responsibly.** Only scan systems you own or have written permission to test. WebSentinel sends real requests (file probes, form inputs, optional port checks), refuses to run without an explicit confirmation, and is intended for learning, your own sites and authorized assessments.

## Contents

- [What it checks](#what-it-checks)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Safety by design](#safety-by-design)
- [How it works](#how-it-works)
- [Sample report](#sample-report)
- [Adding your own check](#adding-your-own-check)
- [Testing](#testing)
- [Project structure](#project-structure)
- [Limitations](#limitations)
- [Roadmap](#roadmap)

## What it checks

| Module | What it looks for | Typical severity |
| --- | --- | --- |
| Security headers | Missing or weak CSP, HSTS, clickjacking protection, `nosniff`, Referrer-Policy, Permissions-Policy; version leaks in `Server` and `X-Powered-By` | Info to Medium |
| TLS and HTTPS | Certificates that fail verification (expired, self-signed, wrong host), certificates expiring within 30 days, HTTP that does not redirect to HTTPS | Medium to High |
| Cookies | Missing `Secure`, `HttpOnly` and `SameSite` flags, rated higher for session-like cookies | Low to Medium |
| Exposed files | `.env`, `.git`, backups, database dumps, `phpinfo`, server status, `.DS_Store`, `robots.txt`, confirmed by checking the file's real content | Info to High |
| Reflected XSS | Input from URL parameters and forms that comes back without HTML-encoding, using a harmless marker (no attack payloads) | High |
| Open ports | Optional concurrent TCP scan, with risky services (databases, Redis, RDP, Telnet) rated High | Info to High |

## Quick start

```bash
git clone https://github.com/Divyanshshhh/modular-web-security-scanner.git
cd modular-web-security-scanner
python -m pip install -r requirements.txt
```

Try it safely on the built-in demo site, which is deliberately flawed and only listens on your own machine. In one terminal:

```bash
python -m tests.vuln_server
```

In a second terminal:

```bash
python -m websentinel -u http://127.0.0.1:8000 --yes-i-have-permission
```

Open `scan_report.md` to see the findings.

## Usage

```bash
python -m websentinel -u https://your-site.example            # prompts for confirmation
python -m websentinel -u https://your-site.example --ports    # also scan common ports
python -m websentinel -u https://your-site.example --ports 22,80,8000-8010 -o report.json
python -m websentinel -u https://your-site.example --fail-on high --yes-i-have-permission
```

You can also run `python scanner.py ...` (kept for compatibility) or install the `websentinel` command with `python -m pip install -e .`.

| Option | Meaning |
| --- | --- |
| `-u, --url` | Target to scan (required) |
| `-o, --output` | Report file. `.json` writes JSON, anything else writes Markdown (default `scan_report.md`) |
| `--ports [LIST]` | Scan TCP ports. No value means common ports; or give `22,80,8000-8010` (max 1024 ports) |
| `--max-pages` | Pages to crawl (default 10) |
| `--timeout` | Seconds per request (default 5) |
| `--delay` | Seconds between requests, to stay polite (default 0.1) |
| `--allow-post` | Also test POST forms. Off by default because they can change data |
| `--ignore-robots` | Crawl pages that `robots.txt` disallows |
| `--fail-on LEVEL` | Exit with code 1 if a finding is at or above `info`, `low`, `medium` or `high`, so CI can block a deployment |
| `--yes-i-have-permission` | Confirm you are authorized, skipping the prompt |
| `-v` | Debug logging |

## Safety by design

| Risk | What WebSentinel does |
| --- | --- |
| Scanning without permission | Refuses to run until the user confirms; non-interactive runs need `--yes-i-have-permission` |
| Changing data on the target | POST forms are skipped unless `--allow-post` is given; login forms (any form with a password field) are never submitted |
| Hitting third parties | The crawler and form tests stay on the target's origin; off-site links and form actions are ignored |
| Attack payloads | The XSS check sends a harmless marker and only looks for it in the reply |
| Leaking secrets it finds | Exposed-file findings record the size and type, never the contents |
| Overloading the target | Request delay, request budget for input tests, 1 MB response cap, port limit, and retry only on idempotent requests |
| False alarms | Files must contain genuine content (for example `[core]` for `.git/config`), and sites that answer 200 to every URL are detected and ignored |
| Hostile targets | Text copied from the target into a report is flattened and cleaned so it cannot inject Markdown |

## How it works

```mermaid
flowchart LR
    A[CLI: confirm permission] --> B[ScanContext: shared client, cached homepage and crawl]
    B --> C1[Headers]
    B --> C2[TLS]
    B --> C3[Cookies]
    B --> C4[Exposed files]
    B --> C5[XSS probing]
    B --> C6[Ports]
    C1 & C2 & C3 & C4 & C5 & C6 --> D[Findings: severity, fix, reference]
    D --> E[Markdown or JSON report]
    D --> F[Exit code for CI]
```

Each check receives a `ScanContext` and returns a list of `Finding` objects. Slow shared work, such as fetching the homepage and crawling, happens once and is reused. Decision logic lives in pure functions (for example `evaluate_headers`), so it can be unit tested without any network.

## Sample report

A real report produced by scanning the demo site is in [`docs/sample-report.md`](docs/sample-report.md).

## Adding your own check

1. Create `websentinel/checks/mycheck.py` with a function that takes a `ScanContext` and returns findings:

```python
from ..context import ScanContext
from ..models import Finding, Severity


def run(ctx: ScanContext) -> list[Finding]:
    res = ctx.homepage()
    if "debug" in res.text.lower():
        return [Finding("Information Disclosure", "Debug text on homepage", Severity.LOW,
                        ctx.target, "The page mentions debug mode.", "Disable debug output.")]
    return []
```

2. Register it in `websentinel/checks/__init__.py`:

```python
Check("Looking for debug text", mycheck.run),
```

## Testing

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m ruff check .
```

The 58 tests run the scanner against a local intentionally vulnerable server and a hardened twin of it. They cover:

- Every check, as pure functions and end to end
- Soft-404 sites, so they produce no false positives
- Crawler limits: same-origin only, page cap, `robots.txt`
- Safety rules: login forms never submitted, POST skipped by default, secrets never reported
- The permission prompt, bad input handling, report formats and CI exit codes

GitHub Actions runs the tests and the linter on Python 3.10 and 3.12 for every push.

## Project structure

```text
modular-web-security-scanner/
├── websentinel/
│   ├── cli.py            # arguments, permission prompt, orchestration
│   ├── context.py        # shared scan state
│   ├── http.py           # HTTP client: timeouts, retries, delay, size cap
│   ├── crawler.py        # same-origin crawler and form extraction
│   ├── models.py         # Finding and Severity
│   ├── scope.py          # URL validation and origin checks
│   ├── reporters.py      # Markdown and JSON reports
│   └── checks/           # headers, tls, cookies, files, xss, ports
├── tests/                # pytest suite and the demo target (vuln_server.py)
├── docs/sample-report.md
├── scanner.py            # compatibility entry point
├── pyproject.toml
└── .github/workflows/ci.yml
```

## Limitations

- WebSentinel is a first-pass auditor, not a replacement for a manual penetration test or for tools such as OWASP ZAP or Burp Suite.
- It does not log in, run JavaScript or test stored XSS, SQL injection or authorization flaws.
- Reflected-XSS results show unencoded reflection, which is a strong signal but needs manual confirmation.
- The port scan is a simple TCP connect scan.

## Roadmap

- Authenticated scanning with a session cookie
- HTML report and SARIF output for GitHub code scanning
- Subdomain-aware scope rules
- More checks: CORS, directory listing, open redirects

## Author

**Divyansh Sharma**, B.Tech CSE (Cyber Security), Galgotias University. Released under the [MIT License](LICENSE).
