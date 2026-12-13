from tests.conftest import make_ctx
from websentinel.checks import files


def test_finds_real_exposed_files(vuln_url):
    paths = {f.title for f in files.run(make_ctx(vuln_url))}
    assert "Exposed file: /.env" in paths
    assert "Exposed file: /.git/config" in paths
    assert "Exposed file: /robots.txt" in paths


def test_exposed_file_contents_are_never_reported(vuln_url):
    for finding in files.run(make_ctx(vuln_url)):
        assert "hunter2" not in finding.description + finding.title


def test_soft_404_site_has_no_false_positives(soft404_url):
    # Every unknown path answers 200, yet only the genuine robots.txt may be reported.
    assert [f.title for f in files.run(make_ctx(soft404_url))] == ["Exposed file: /robots.txt"]


def test_secure_site_only_has_robots_info(secure_url):
    found = files.run(make_ctx(secure_url))
    assert [f.title for f in found] == ["Exposed file: /robots.txt"]
    assert found[0].severity.name == "INFO"


def test_validators_reject_html_error_pages():
    class Fake:
        headers = {"Content-Type": "text/html"}
        text = "[core] FOO=bar"
        content = b"x"

    env, git = files.CANDIDATES[0], files.CANDIDATES[1]
    assert not env.looks_real(Fake()) and not git.looks_real(Fake())
