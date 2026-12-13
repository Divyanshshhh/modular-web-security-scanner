from tests.conftest import make_ctx
from tests.vuln_server import HITS
from websentinel.checks import xss


def test_detects_reflection_in_url_parameter_and_form(vuln_url):
    found = xss.run(make_ctx(vuln_url))
    assert found and all(f.severity.name == "HIGH" for f in found)
    assert any("search" in f.url for f in found)


def test_encoded_output_is_not_flagged(secure_url):
    assert xss.run(make_ctx(secure_url)) == []


def test_safe_endpoint_never_reported(vuln_url):
    assert not any("/safe" in f.url for f in xss.run(make_ctx(vuln_url)))


def test_login_forms_are_never_submitted(vuln_url):
    xss.run(make_ctx(vuln_url, allow_post=True))
    assert "POST /login" not in HITS


def test_post_forms_skipped_by_default(vuln_url):
    xss.run(make_ctx(vuln_url))
    assert "POST /comment" not in HITS


def test_post_forms_tested_when_allowed(vuln_url):
    found = xss.run(make_ctx(vuln_url, allow_post=True))
    assert "POST /comment" in HITS
    assert any(f.url.endswith("/comment") for f in found)


def test_probe_is_harmless_marker():
    probe = xss.make_probe()
    assert "<script" not in probe and probe.startswith("wsx")
