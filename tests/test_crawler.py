from tests.vuln_server import HITS
from websentinel.crawler import Crawler
from websentinel.http import Client


def crawl(url, **kwargs):
    return Crawler(Client(timeout=3), url, **kwargs).crawl()


def test_crawler_stays_on_origin_and_extracts_forms(vuln_url):
    pages = crawl(vuln_url)
    assert all(p.url.startswith(vuln_url[:-1]) for p in pages)
    assert not any("offsite" in hit for hit in HITS)
    home = pages[0]
    assert {f.method for f in home.forms} == {"get", "post"}


def test_crawler_respects_max_pages(vuln_url):
    assert len(crawl(vuln_url, max_pages=2)) == 2


def test_crawler_honours_robots_by_default(vuln_url):
    crawl(vuln_url)
    assert "/private/page" not in HITS


def test_crawler_can_ignore_robots(vuln_url):
    crawl(vuln_url, respect_robots=False)
    assert "/private/page" in HITS
