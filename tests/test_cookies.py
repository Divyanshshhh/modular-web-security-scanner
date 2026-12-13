from tests.conftest import make_ctx
from websentinel.checks.cookies import CookieInfo, evaluate_cookies, run


def titles(findings):
    return [f.title for f in findings]


def test_session_cookie_without_flags_is_medium():
    cookie = CookieInfo("sessionid", secure=False, httponly=False, samesite=None)
    found = evaluate_cookies("https://x/", [cookie], is_https=True)
    assert titles(found) == [
        "Cookie missing Secure flag: sessionid",
        "Cookie missing HttpOnly flag: sessionid",
        "Cookie missing SameSite attribute: sessionid",
    ]
    assert found[0].severity.name == "MEDIUM"


def test_plain_cookie_is_lower_severity():
    cookie = CookieInfo("theme", secure=True, httponly=False, samesite="Lax")
    found = evaluate_cookies("https://x/", [cookie], is_https=True)
    assert len(found) == 1 and found[0].severity.name == "LOW"


def test_secure_flag_not_required_on_http():
    cookie = CookieInfo("sessionid", secure=False, httponly=True, samesite="Lax")
    assert evaluate_cookies("http://x/", [cookie], is_https=False) == []


def test_live_server_flags(vuln_url, secure_url):
    flagged = run(make_ctx(vuln_url))
    assert any("HttpOnly" in f.title for f in flagged)
    assert run(make_ctx(secure_url)) == []
