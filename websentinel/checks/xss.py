from __future__ import annotations

import secrets
from urllib.parse import parse_qsl, urlparse

import requests

from ..context import ScanContext
from ..crawler import Form
from ..models import Finding, Severity
from ..scope import same_origin

TEXT_TYPES = {"text", "search", "email", "url", "tel", "textarea"}
SKIP_TYPES = {"submit", "button", "image", "reset", "file", "checkbox", "radio"}
MAX_REQUESTS = 40


def make_probe() -> str:
    """A harmless marker with HTML metacharacters. It is only ever *looked for* in the reply."""
    token = "wsx" + secrets.token_hex(4)
    return f"{token}\"'<{token}>"


def _reflected(res: requests.Response, probe: str) -> bool:
    content_type = res.headers.get("Content-Type", "").lower()
    return ("html" in content_type or "text" in content_type) and probe in res.text


def _finding(url: str, kind: str, names: list[str]) -> Finding:
    return Finding(
        "Vulnerability",
        "Reflected input is not HTML-encoded (possible XSS)",
        Severity.HIGH,
        url,
        f"Input sent in the {kind} '{', '.join(names)}' is echoed back without HTML-encoding, "
        'so special characters such as < and " arrive intact.',
        "HTML-encode user input when writing it into a page, and add a Content-Security-Policy.",
        "OWASP A03:2021 Injection (Cross-Site Scripting)",
    )


def test_form(ctx: ScanContext, form: Form) -> Finding | None:
    """Return a finding if the form reflects a probe unencoded. Skips risky forms."""
    if not same_origin(form.action, ctx.target):
        return None
    if any(f.type == "password" for f in form.fields):
        return None  # never submit login forms
    if form.method == "post" and not ctx.allow_post:
        return None
    probed = [f for f in form.fields if f.type in TEXT_TYPES or f.type == "text"]
    if not probed:
        return None
    data = {f.name: f.value for f in form.fields if f.type not in SKIP_TYPES}
    probes = {f.name: make_probe() for f in probed}
    data.update(probes)
    try:
        if form.method == "post":
            res = ctx.client.post(form.action, data=data, allow_redirects=True)
        else:
            res = ctx.client.get(form.action, params=data, allow_redirects=True)
    except requests.RequestException:
        return None
    names = sorted(name for name, probe in probes.items() if _reflected(res, probe))
    return _finding(form.action, "form field", names) if names else None


def test_query_params(ctx: ScanContext, url: str, tested: set) -> list[Finding]:
    parts = urlparse(url)
    params = parse_qsl(parts.query, keep_blank_values=True)
    base = f"{parts.scheme}://{parts.netloc}{parts.path}"
    findings = []
    for name in dict.fromkeys(k for k, _ in params):
        if (parts.path, name) in tested:
            continue
        tested.add((parts.path, name))
        probe = make_probe()
        sent = [(k, probe if k == name else v) for k, v in params]
        try:
            res = ctx.client.get(base, params=sent, allow_redirects=True)
        except requests.RequestException:
            continue
        if _reflected(res, probe):
            findings.append(_finding(base, "URL parameter", [name]))
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    seen_forms: set = set()
    seen_params: set = set()
    budget = MAX_REQUESTS
    for page in ctx.pages():
        if budget <= 0:
            break
        budget -= 1
        findings.extend(test_query_params(ctx, page.url, seen_params))
        for form in page.forms:
            key = (form.action, form.method, tuple(f.name for f in form.fields))
            if key in seen_forms or budget <= 0:
                continue
            seen_forms.add(key)
            budget -= 1
            found = test_form(ctx, form)
            if found:
                findings.append(found)
    return findings
