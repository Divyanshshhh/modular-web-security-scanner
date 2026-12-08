\# WebSentinel — Web Security Header \& Sensitive File Scanner



A lightweight Python CLI security scanner that audits websites for missing HTTP security headers and accidentally exposed sensitive files.



\## Features

\- \*\*HTTP Security Header Audit:\*\* Checks for `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, and `X-Content-Type-Options`.

\- \*\*Sensitive Endpoint Discovery:\*\* Probes for publicly accessible `/.env`, `/.git/config`, and `/robots.txt` files.



\## Installation \& Usage

```bash

python -m pip install -r requirements.txt

python scanner.py \[https://example.com](https://example.com)

