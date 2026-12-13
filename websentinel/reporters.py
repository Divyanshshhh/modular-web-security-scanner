from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import Finding, Severity


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.category, f.title, f.url))


def _clean(text: str, limit: int = 400) -> str:
    """Target-controlled text goes into a report, so flatten it and strip markdown tricks."""
    text = re.sub(r"\s+", " ", text).strip()[:limit]
    return text.replace("`", "'")


def counts(findings: list[Finding]) -> dict[str, int]:
    tally = Counter(f.severity for f in findings)
    return {sev.label: tally.get(sev, 0) for sev in sorted(Severity, reverse=True)}


def render_markdown(target: str, findings: list[Finding], started: datetime, seconds: float) -> str:
    ordered = sort_findings(findings)
    lines = [
        "# WebSentinel Security Report",
        "",
        f"- **Target:** `{_clean(target)}`",
        f"- **Scan started (UTC):** {started.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Duration:** {seconds:.1f} seconds",
        f"- **Tool version:** WebSentinel {__version__}",
        f"- **Total findings:** {len(findings)}",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    lines += [f"| {label} | {n} |" for label, n in counts(findings).items()]
    lines += ["", "## Findings", ""]
    if not ordered:
        lines.append("No issues were found by the enabled checks.")
    for i, f in enumerate(ordered, 1):
        lines += [
            f"### {i}. [{f.severity.label.upper()}] {_clean(f.title)}",
            "",
            f"- **Category:** {f.category}",
            f"- **Affected:** `{_clean(f.url)}`",
            f"- **Details:** {_clean(f.description)}",
        ]
        if f.recommendation:
            lines.append(f"- **Recommended fix:** {_clean(f.recommendation)}")
        if f.reference:
            lines.append(f"- **Reference:** {f.reference}")
        lines.append("")
    lines += [
        "---",
        "This automated report lists likely issues. Review each one manually before acting.",
    ]
    return "\n".join(lines) + "\n"


def render_json(target: str, findings: list[Finding], started: datetime, seconds: float) -> str:
    payload = {
        "tool": "WebSentinel",
        "version": __version__,
        "target": target,
        "started_utc": started.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "duration_seconds": round(seconds, 2),
        "summary": counts(findings),
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }
    return json.dumps(payload, indent=2)


def write_report(path: str, target: str, findings: list[Finding], started: datetime, seconds: float):
    render = render_json if path.lower().endswith(".json") else render_markdown
    Path(path).write_text(render(target, findings, started, seconds), encoding="utf-8")
    return path
