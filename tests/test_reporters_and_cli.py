import json
from datetime import datetime, timezone

from websentinel import cli
from websentinel.models import Finding, Severity
from websentinel.reporters import render_json, render_markdown, sort_findings

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
FINDINGS = [
    Finding("A", "Low one", Severity.LOW, "http://t/", "d", "fix"),
    Finding("A", "High one", Severity.HIGH, "http://t/", "d", "fix", "OWASP"),
    Finding("A", "Evil `title`\n# injected", Severity.INFO, "http://t/`x`", "line1\n\nline2"),
]


def test_findings_sorted_high_first():
    assert [f.title for f in sort_findings(FINDINGS)][0] == "High one"


def test_markdown_report_contents():
    md = render_markdown("http://t/", FINDINGS, NOW, 1.2)
    assert md.index("High one") < md.index("Low one")
    assert "| High | 1 |" in md and "Total findings:** 3" in md
    assert "`title`" not in md and "\n# injected" not in md  # target-controlled text is flattened


def test_json_report_is_valid():
    data = json.loads(render_json("http://t/", FINDINGS, NOW, 1.2))
    assert data["summary"]["High"] == 1 and data["findings"][0]["severity"] == "High"


def test_cli_refuses_without_permission(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.main(["-u", "http://127.0.0.1:9/"]) == 2
    assert "--yes-i-have-permission" in capsys.readouterr().err


def test_cli_prompt_must_be_yes(monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "no")
    assert cli.main(["-u", "http://127.0.0.1:9/"]) == 2


def test_cli_rejects_bad_url_and_ports():
    for argv in (
        ["-u", "ftp://x", "--yes-i-have-permission"],
        ["-u", "http://x", "--ports", "99999", "--yes-i-have-permission"],
    ):
        try:
            cli.main(argv)
        except SystemExit as exc:
            assert exc.code == 2
        else:
            raise AssertionError("expected SystemExit")


def test_end_to_end_vulnerable_target_fails_gate(vuln_url, tmp_path):
    out = tmp_path / "r.json"
    code = cli.main(
        [
            "-u",
            vuln_url,
            "-o",
            str(out),
            "--delay",
            "0",
            "--fail-on",
            "high",
            "--yes-i-have-permission",
        ]
    )
    data = json.loads(out.read_text())
    assert code == 1 and data["summary"]["High"] >= 3


def test_end_to_end_secure_target_passes_gate(secure_url, tmp_path):
    out = tmp_path / "r.md"
    code = cli.main(
        [
            "-u",
            secure_url,
            "-o",
            str(out),
            "--delay",
            "0",
            "--fail-on",
            "low",
            "--yes-i-have-permission",
        ]
    )
    assert code == 0 and out.read_text().startswith("# WebSentinel Security Report")
