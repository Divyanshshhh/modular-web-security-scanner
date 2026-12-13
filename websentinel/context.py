from __future__ import annotations

from dataclasses import dataclass, field

import requests

from .crawler import Crawler, Page
from .http import Client


@dataclass
class ScanContext:
    """Everything a check needs. Expensive results are fetched once and shared."""

    target: str
    client: Client
    allow_post: bool = False
    max_pages: int = 10
    respect_robots: bool = True
    ports: list[int] | None = None
    _home: requests.Response | None = field(default=None, init=False, repr=False)
    _pages: list[Page] | None = field(default=None, init=False, repr=False)

    def homepage(self) -> requests.Response:
        if self._home is None:
            self._home = self.client.get(self.target, allow_redirects=True)
        return self._home

    def pages(self) -> list[Page]:
        if self._pages is None:
            crawler = Crawler(self.client, self.target, self.max_pages, self.respect_robots)
            self._pages = crawler.crawl()
        return self._pages
