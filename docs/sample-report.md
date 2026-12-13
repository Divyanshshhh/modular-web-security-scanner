# WebSentinel Security Report

- **Target:** `http://127.0.0.1:8000/`
- **Scan started (UTC):** 2026-12-13 03:25:09
- **Duration:** 0.0 seconds
- **Tool version:** WebSentinel 3.0.0
- **Total findings:** 16

## Summary

| Severity | Count |
| --- | --- |
| High | 5 |
| Medium | 2 |
| Low | 5 |
| Info | 4 |

## Findings

### 1. [HIGH] Exposed file: /.env

- **Category:** Information Disclosure
- **Affected:** `http://127.0.0.1:8000/.env`
- **Details:** Environment file is publicly accessible (HTTP 200) and its content looks genuine (38 bytes read; contents are never stored or reported).
- **Recommended fix:** Remove the file from the web root or block access to it, and rotate any secrets it held.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 2. [HIGH] Exposed file: /.git/config

- **Category:** Information Disclosure
- **Affected:** `http://127.0.0.1:8000/.git/config`
- **Details:** Git repository config is publicly accessible (HTTP 200) and its content looks genuine (36 bytes read; contents are never stored or reported).
- **Recommended fix:** Remove the file from the web root or block access to it, and rotate any secrets it held.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 3. [HIGH] Reflected input is not HTML-encoded (possible XSS)

- **Category:** Vulnerability
- **Affected:** `http://127.0.0.1:8000/comment`
- **Details:** Input sent in the form field 'comment' is echoed back without HTML-encoding, so special characters such as < and " arrive intact.
- **Recommended fix:** HTML-encode user input when writing it into a page, and add a Content-Security-Policy.
- **Reference:** OWASP A03:2021 Injection (Cross-Site Scripting)

### 4. [HIGH] Reflected input is not HTML-encoded (possible XSS)

- **Category:** Vulnerability
- **Affected:** `http://127.0.0.1:8000/search`
- **Details:** Input sent in the form field 'q' is echoed back without HTML-encoding, so special characters such as < and " arrive intact.
- **Recommended fix:** HTML-encode user input when writing it into a page, and add a Content-Security-Policy.
- **Reference:** OWASP A03:2021 Injection (Cross-Site Scripting)

### 5. [HIGH] Reflected input is not HTML-encoded (possible XSS)

- **Category:** Vulnerability
- **Affected:** `http://127.0.0.1:8000/search`
- **Details:** Input sent in the URL parameter 'q' is echoed back without HTML-encoding, so special characters such as < and " arrive intact.
- **Recommended fix:** HTML-encode user input when writing it into a page, and add a Content-Security-Policy.
- **Reference:** OWASP A03:2021 Injection (Cross-Site Scripting)

### 6. [MEDIUM] Cookie missing HttpOnly flag: sessionid

- **Category:** Cookies
- **Affected:** `http://127.0.0.1:8000/`
- **Details:** JavaScript can read this session-like cookie, so an XSS bug could steal it.
- **Recommended fix:** Set the HttpOnly attribute.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 7. [MEDIUM] Missing Content-Security-Policy header

- **Category:** Misconfiguration
- **Affected:** `http://127.0.0.1:8000/`
- **Details:** No CSP is set, so the browser cannot limit where scripts and other content load from.
- **Recommended fix:** Add a Content-Security-Policy header, for example: default-src 'self'.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 8. [LOW] Cookie missing SameSite attribute: sessionid

- **Category:** Cookies
- **Affected:** `http://127.0.0.1:8000/`
- **Details:** Without SameSite the cookie is sent on cross-site requests, which helps CSRF.
- **Recommended fix:** Set SameSite=Lax or SameSite=Strict.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 9. [LOW] Missing X-Content-Type-Options: nosniff

- **Category:** Misconfiguration
- **Affected:** `http://127.0.0.1:8000/`
- **Details:** Browsers may guess content types, which can turn uploads into executable content.
- **Recommended fix:** Add X-Content-Type-Options: nosniff.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 10. [LOW] Missing clickjacking protection

- **Category:** Misconfiguration
- **Affected:** `http://127.0.0.1:8000/`
- **Details:** Neither X-Frame-Options nor CSP frame-ancestors is set, so other sites can embed this page.
- **Recommended fix:** Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 11. [LOW] Server version disclosed

- **Category:** Misconfiguration
- **Affected:** `http://127.0.0.1:8000/`
- **Details:** The Server header reveals a software version: Apache/2.4.41 (Ubuntu).
- **Recommended fix:** Hide version numbers in the Server header.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 12. [LOW] Technology disclosed in X-Powered-By

- **Category:** Misconfiguration
- **Affected:** `http://127.0.0.1:8000/`
- **Details:** The X-Powered-By header reveals: PHP/7.4.3.
- **Recommended fix:** Remove the X-Powered-By header.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 13. [INFO] Exposed file: /robots.txt

- **Category:** Information Disclosure
- **Affected:** `http://127.0.0.1:8000/robots.txt`
- **Details:** robots.txt is publicly accessible (HTTP 200) and its content looks genuine (33 bytes read; contents are never stored or reported).
- **Recommended fix:** Make sure robots.txt does not list paths you consider secret.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 14. [INFO] Missing Permissions-Policy header

- **Category:** Misconfiguration
- **Affected:** `http://127.0.0.1:8000/`
- **Details:** Browser features such as camera and location are not explicitly restricted.
- **Recommended fix:** Add a Permissions-Policy header that disables features the site does not use.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 15. [INFO] Missing Referrer-Policy header

- **Category:** Misconfiguration
- **Affected:** `http://127.0.0.1:8000/`
- **Details:** Full page URLs may be sent to other sites in the Referer header.
- **Recommended fix:** Add Referrer-Policy: strict-origin-when-cross-origin.
- **Reference:** OWASP A05:2021 Security Misconfiguration

### 16. [INFO] Open port 8000 (Unknown)

- **Category:** Network Exposure
- **Affected:** `127.0.0.1:8000`
- **Details:** A TCP port is open.
- **Recommended fix:** Confirm this service is meant to be reachable.
- **Reference:** OWASP A05:2021 Security Misconfiguration

---
This automated report lists likely issues. Review each one manually before acting.
