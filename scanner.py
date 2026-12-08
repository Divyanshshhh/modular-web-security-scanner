import argparse
from modules.crawler import WebCrawler
from modules.web_checks import check_security_headers, check_sensitive_files, check_reflected_xss
from modules.network_checks import scan_ports, check_ssl_certificate
from modules.reporter import save_markdown_report

def main():
    parser = argparse.ArgumentParser(description="WebSentinel v2.0 — Modular Web & Network Security Scanner")
    parser.add_argument("-u", "--url", required=True, help="Target URL (e.g., https://example.com)")
    parser.add_argument("-o", "--output", default="scan_report.md", help="Output report filename")
    parser.add_argument("--ports", action="store_true", help="Enable common TCP port scanning")
    args = parser.parse_args()

    target = args.url if args.url.startswith("http") else "https://" + args.url
    print(f"\n[*] Initializing WebSentinel v2.0 against: {target}")
    print("=" * 60)

    crawler = WebCrawler(target)
    findings = []

    print("[1/5] Auditing HTTP Security Headers...")
    findings.extend(check_security_headers(crawler.session, target))

    print("[2/5] Checking SSL/TLS Certificate Validity...")
    findings.extend(check_ssl_certificate(target))

    print("[3/5] Probing for Exposed Sensitive Files...")
    findings.extend(check_sensitive_files(crawler.session, target))

    print("[4/5] Crawling Internal Pages & Testing Forms for Reflected XSS...")
    pages = crawler.get_internal_links(max_links=5)
    print(f"      Discovered {len(pages)} internal page(s) to inspect.")
    for page in pages:
        forms = crawler.get_forms(page)
        if forms:
            findings.extend(check_reflected_xss(crawler.session, forms))

    if args.ports:
        print("[5/5] Scanning Common TCP Ports...")
        findings.extend(scan_ports(target))
    else:
        print("[5/5] Port Scan skipped (use --ports to enable).")

    report_path = save_markdown_report(target, findings, args.output)
    print("=" * 60)
    print(f"[+] Scan Complete! {len(findings)} total finding(s) recorded.")
    print(f"[+] Full report saved to: {report_path}\n")

if __name__ == "__main__":
    main()