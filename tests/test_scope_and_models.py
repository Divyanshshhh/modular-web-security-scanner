import pytest

from websentinel.models import Severity
from websentinel.scope import normalize_url, same_origin


def test_normalize_adds_https_and_path():
    assert normalize_url("example.com") == "https://example.com/"


def test_normalize_keeps_http_port_and_query_but_drops_fragment():
    assert normalize_url("http://localhost:8000/a?x=1#top") == "http://localhost:8000/a?x=1"


@pytest.mark.parametrize("bad", ["", "   ", "ftp://example.com", "http://", "javascript:alert(1)"])
def test_normalize_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        normalize_url(bad)


def test_same_origin():
    assert same_origin("http://a.com/x", "http://A.com/y")
    assert not same_origin("http://a.com", "https://a.com")
    assert not same_origin("http://a.com", "http://b.com")


def test_severity_parse_and_order():
    assert Severity.parse("HIGH") is Severity.HIGH
    assert Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO
    with pytest.raises(ValueError):
        Severity.parse("critical")
