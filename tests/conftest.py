import pytest

from tests.vuln_server import serve
from websentinel.context import ScanContext
from websentinel.http import Client


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch):
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def vuln_url():
    with serve() as url:
        yield url


@pytest.fixture
def secure_url():
    with serve(secure=True) as url:
        yield url


@pytest.fixture
def soft404_url():
    with serve(soft404=True) as url:
        yield url


def make_ctx(url, **kwargs):
    return ScanContext(target=url, client=Client(timeout=3, delay=0), **kwargs)
