from __future__ import annotations

import time

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

DEFAULT_UA = "WebSentinel/3.0 (+https://github.com/Divyanshshhh/modular-web-security-scanner)"


class Client:
    """requests wrapper with timeouts, retries, polite delays and a response size cap."""

    def __init__(
        self,
        timeout: float = 5.0,
        delay: float = 0.0,
        max_bytes: int = 1_000_000,
        user_agent: str = DEFAULT_UA,
        trust_env: bool = True,
    ):
        self.timeout = timeout
        self.delay = delay
        self.max_bytes = max_bytes
        self.user_agent = user_agent
        self._last_request = 0.0
        self.session = requests.Session()
        self.session.trust_env = trust_env
        self.session.headers["User-Agent"] = user_agent
        retry = Retry(
            total=2,
            backoff_factor=0.3,
            status_forcelist=(502, 503, 504),
            allowed_methods=frozenset({"GET", "HEAD"}),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    def _throttle(self) -> None:
        if self.delay:
            wait = self.delay - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
        self._last_request = time.monotonic()

    def request(self, method: str, url: str, *, max_bytes: int | None = None, **kwargs):
        self._throttle()
        limit = max_bytes or self.max_bytes
        kwargs.setdefault("timeout", self.timeout)
        response = self.session.request(method, url, stream=True, **kwargs)
        chunks: list[bytes] = []
        size = 0
        try:
            for chunk in response.iter_content(chunk_size=8192):
                chunks.append(chunk)
                size += len(chunk)
                if size >= limit:
                    break
        finally:
            response.close()
        response._content = b"".join(chunks)[:limit]
        response._content_consumed = True
        return response

    def get(self, url: str, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs):
        return self.request("POST", url, **kwargs)
