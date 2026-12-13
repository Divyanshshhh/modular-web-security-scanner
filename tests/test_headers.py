from tests.conftest import make_ctx
from websentinel.checks.headers import evaluate_headers, run
from websentinel.models import Severity

GOOD = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=()",
    "Server": "nginx",
}


def titles(findings):
    return {f.title for f in findings}


def test_good_headers_have_no_findings():
    assert evaluate_headers("https://x/", GOOD, is_https=True) == []


def test_empty_headers_report_everything_on_https():
    found = titles(evaluate_headers("https://x/", {}, is_https=True))
    assert "Missing Content-Security-Policy header" in found
    assert "Missing Strict-Transport-Security header" in found
    assert "Missing clickjacking protection" in found


def test_hsts_is_not_required_on_plain_http():
    found = titles(evaluate_headers("http://x/", {}, is_https=False))
    assert "Missing Strict-Transport-Security header" not in found


def test_header_names_are_case_insensitive():
    lowered = {k.lower(): v for k, v in GOOD.items()}
    assert evaluate_headers("https://x/", lowered, is_https=True) == []


def test_weak_hsts_and_unsafe_csp():
    headers = {
        **GOOD,
        "Strict-Transport-Security": "max-age=60",
        "Content-Security-Policy": "script-src 'unsafe-inline'",
    }
    found = titles(evaluate_headers("https://x/", headers, is_https=True))
    assert "Weak Strict-Transport-Security max-age" in found
    assert "Weak Content-Security-Policy" in found


def test_frame_ancestors_replaces_x_frame_options():
    headers = {k: v for k, v in GOOD.items() if k != "X-Frame-Options"}
    headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    assert "Missing clickjacking protection" not in titles(
        evaluate_headers("https://x/", headers, is_https=True)
    )


def test_version_disclosure():
    found = evaluate_headers(
        "https://x/", {**GOOD, "Server": "Apache/2.4.41", "X-Powered-By": "PHP"}, is_https=True
    )
    assert {"Server version disclosed", "Technology disclosed in X-Powered-By"} <= titles(found)


def test_live_vulnerable_server(vuln_url):
    found = run(make_ctx(vuln_url))
    assert any(f.title == "Missing Content-Security-Policy header" for f in found)
    assert all(f.severity <= Severity.MEDIUM for f in found)


def test_live_secure_server_is_clean(secure_url):
    assert run(make_ctx(secure_url)) == []


def test_unreachable_target_gives_info_finding():
    found = run(make_ctx("http://127.0.0.1:1/"))
    assert found[0].title == "Target unreachable" and found[0].severity is Severity.INFO
