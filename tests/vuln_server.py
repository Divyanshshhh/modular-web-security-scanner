"""A deliberately flawed demo website for testing WebSentinel safely on your own machine.

Run it with:  python -m tests.vuln_server      (serves http://127.0.0.1:8000)
"""

from __future__ import annotations

import html
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HITS: list[str] = []

PAGE = """<html><head><title>Demo target</title></head><body>
<h1>Demo target</h1>
<a href="/search?q=hello">Search</a> <a href="/safe?q=hello">Safe search</a>
<a href="/about">About</a> <a href="/private/page">Private</a>
<a href="https://example.org/offsite">Offsite</a>
<form action="/search" method="get"><input type="text" name="q"><input type="submit" value="Go"></form>
<form action="/login" method="post"><input name="user"><input type="password" name="password"></form>
<form action="/comment" method="post"><input name="comment"></form>
</body></html>"""

SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=()",
}


class DemoHandler(BaseHTTPRequestHandler):
    secure = False  # True: send hardening headers, encode output, hide files
    soft404 = False  # True: unknown pages answer 200 instead of 404

    def log_message(self, *args):
        pass

    def version_string(self):
        return "demo" if self.secure else "Apache/2.4.41 (Ubuntu)"

    def _send(self, body: str, status=200, ctype="text/html", extra=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if self.secure:
            for key, value in SECURE_HEADERS.items():
                self.send_header(key, value)
        else:
            self.send_header("X-Powered-By", "PHP/7.4.3")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _reflect(self, value: str) -> str:
        shown = html.escape(value) if self.secure else value
        return f"<html><body>Results for: {shown}</body></html>"

    def _not_found(self):
        if self.soft404:
            self._send("<html><body>Sorry, nothing here (soft 404)</body></html>")
        else:
            self._send("Not found", 404, "text/plain")

    def do_GET(self):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        HITS.append(self.path)
        if path == "/":
            cookie = "sessionid=abc123; Path=/"
            if self.secure:
                cookie += "; HttpOnly; SameSite=Lax"
            self._send(PAGE, extra={"Set-Cookie": cookie})
        elif path == "/search":
            self._send(self._reflect(query.get("q", [""])[0]))
        elif path == "/safe":
            self._send(f"<html><body>{html.escape(query.get('q', [''])[0])}</body></html>")
        elif path in ("/about", "/private/page"):
            self._send("<html><body>Plain page</body></html>")
        elif path == "/robots.txt":
            self._send("User-agent: *\nDisallow: /private\n", ctype="text/plain")
        elif path == "/.env" and not self.secure and not self.soft404:
            self._send("DB_PASSWORD=hunter2\nSECRET_KEY=abc123\n", ctype="text/plain")
        elif path == "/.git/config" and not self.secure and not self.soft404:
            self._send("[core]\n\trepositoryformatversion = 0\n", ctype="text/plain")
        else:
            self._not_found()

    def do_POST(self):
        HITS.append("POST " + self.path)
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        if urlparse(self.path).path == "/comment":
            self._send(self._reflect(form.get("comment", [""])[0]))
        else:
            self._send("<html><body>Login failed</body></html>", 401)


@contextmanager
def serve(secure: bool = False, soft404: bool = False):
    HITS.clear()
    handler = type("Handler", (DemoHandler,), {"secure": secure, "soft404": soft404})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8000), DemoHandler)
    print("Demo target running at http://127.0.0.1:8000  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
