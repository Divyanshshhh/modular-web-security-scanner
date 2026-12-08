import requests

SECURITY_HEADERS = {
    "Content-Security-Policy": ("Medium", "Protects against Cross-Site Scripting (XSS) and data injection."),
    "Strict-Transport-Security": ("Medium", "Forces browsers to use secure HTTPS connections."),
    "X-Frame-Options": ("Low", "Prevents Clickjacking by blocking iframe embedding."),
    "X-Content-Type-Options": ("Low", "Prevents MIME-type sniffing attacks.")
}

SENSITIVE_FILES = ["/.env", "/.git/config", "/robots.txt", "/backup.zip", "/config.php.bak"]
XSS_PAYLOAD = "<script>alert('WebSentinel_XSS')</script>"

def check_security_headers(session, url, timeout=5):
    findings = []
    try:
        res = session.get(url, timeout=timeout)
        for header, (severity, desc) in SECURITY_HEADERS.items():
            if header not in res.headers:
                findings.append({
                    "category": "Misconfiguration",
                    "title": f"Missing {header} Header",
                    "severity": severity,
                    "url": url,
                    "description": desc
                })
    except requests.RequestException as e:
        findings.append({
            "category": "Connection",
            "title": "Target Unreachable",
            "severity": "Info",
            "url": url,
            "description": str(e)
        })
    return findings

def check_sensitive_files(session, base_url, timeout=5):
    findings = []
    for path in SENSITIVE_FILES:
        target = base_url.rstrip("/") + path
        try:
            res = session.get(target, timeout=timeout, allow_redirects=False)
            if res.status_code == 200 and len(res.text.strip()) > 0:
                severity = "High" if path in ["/.env", "/.git/config", "/backup.zip"] else "Info"
                findings.append({
                    "category": "Information Disclosure",
                    "title": f"Exposed File: {path}",
                    "severity": severity,
                    "url": target,
                    "description": f"File is publicly accessible (HTTP 200, {len(res.text)} bytes)."
                })
        except requests.RequestException:
            continue
    return findings

def check_reflected_xss(session, forms, timeout=5):
    findings = []
    for form in forms:
        payload_data = {field: XSS_PAYLOAD for field in form["inputs"]}
        try:
            if form["method"] == "post":
                res = session.post(form["action"], data=payload_data, timeout=timeout)
            else:
                res = session.get(form["action"], params=payload_data, timeout=timeout)

            if XSS_PAYLOAD in res.text:
                findings.append({
                    "category": "Vulnerability",
                    "title": "Reflected Cross-Site Scripting (XSS)",
                    "severity": "High",
                    "url": form["action"],
                    "description": f"Unescaped payload reflected via {form['method'].upper()} inputs: {form['inputs']}"
                })
        except requests.RequestException:
            continue
    return findings