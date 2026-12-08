from datetime import datetime

def save_markdown_report(target, findings, filename="scan_report.md"):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    high = sum(1 for f in findings if f["severity"] == "High")
    med = sum(1 for f in findings if f["severity"] == "Medium")
    low = sum(1 for f in findings if f["severity"] == "Low")

    lines = [
        "# WebSentinel v2.0 — Security Audit Report",
        f"- **Target URL:** `{target}`",
        f"- **Scan Timestamp:** {now}",
        f"- **Summary:** **{high} High** | **{med} Medium** | **{low} Low** | Total Findings: {len(findings)}\n",
        "---\n",
        "## Detailed Findings\n"
    ]

    if not findings:
        lines.append("No vulnerabilities or misconfigurations detected.")
    else:
        for idx, item in enumerate(findings, 1):
            lines.append(f"### {idx}. [{item['severity'].upper()}] {item['title']}")
            lines.append(f"- **Category:** {item['category']}")
            lines.append(f"- **Affected Target:** `{item['url']}`")
            lines.append(f"- **Details:** {item['description']}\n")

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return filename