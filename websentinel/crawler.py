from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup

from .http import Client
from .scope import origin, same_origin

log = logging.getLogger(__name__)

SKIP_EXTENSIONS = (
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".pdf",
    ".zip", ".gz", ".mp3", ".mp4", ".woff", ".woff2", ".ttf",
)  # fmt: skip


@dataclass
class FormField:
    name: str
    type: str
    value: str = ""


@dataclass
class Form:
    action: str
    method: str
    fields: list[FormField] = field(default_factory=list)


@dataclass
class Page:
    url: str
    forms: list[Form] = field(default_factory=list)


class Crawler:
    """Small breadth-first crawler that stays on one origin and honours robots.txt."""

    def __init__(self, client: Client, start_url: str, max_pages: int = 10, respect_robots=True):
        self.client = client
        self.start_url = start_url
        self.max_pages = max_pages
        self.robots = self._load_robots() if respect_robots else None

    def _load_robots(self) -> RobotFileParser | None:
        parser = RobotFileParser()
        try:
            res = self.client.get(origin(self.start_url) + "/robots.txt", allow_redirects=False)
        except requests.RequestException:
            return None
        if res.status_code != 200:
            return None
        parser.parse(res.text.splitlines())
        return parser

    def crawl(self) -> list[Page]:
        queue = deque([self.start_url])
        seen = {self.start_url}
        pages: list[Page] = []
        while queue and len(pages) < self.max_pages:
            url = queue.popleft()
            if self.robots and not self.robots.can_fetch(self.client.user_agent, url):
                log.info("robots.txt disallows %s, skipping", url)
                continue
            try:
                res = self.client.get(url, allow_redirects=True)
            except requests.RequestException as exc:
                log.info("could not fetch %s: %s", url, exc)
                continue
            if "html" not in res.headers.get("Content-Type", "").lower():
                continue
            final_url = res.url
            if not same_origin(final_url, self.start_url):
                continue
            soup = BeautifulSoup(res.text, "html.parser")
            pages.append(Page(final_url, self._extract_forms(soup, final_url)))
            for anchor in soup.find_all("a", href=True):
                link = urljoin(final_url, anchor["href"]).split("#")[0]
                if self._should_visit(link) and link not in seen:
                    seen.add(link)
                    queue.append(link)
        return pages

    def _should_visit(self, link: str) -> bool:
        parts = urlparse(link)
        return (
            parts.scheme in ("http", "https")
            and same_origin(link, self.start_url)
            and not parts.path.lower().endswith(SKIP_EXTENSIONS)
        )

    @staticmethod
    def _extract_forms(soup: BeautifulSoup, page_url: str) -> list[Form]:
        forms = []
        for form in soup.find_all("form"):
            fields = []
            for el in form.find_all(["input", "textarea", "select"]):
                name = el.get("name")
                if not name:
                    continue
                default_type = el.name if el.name != "input" else "text"
                ftype = (el.get("type") or default_type).lower()
                fields.append(FormField(name=name, type=ftype, value=el.get("value") or ""))
            forms.append(
                Form(
                    action=urljoin(page_url, form.get("action") or ""),
                    method=(form.get("method") or "get").lower(),
                    fields=fields,
                )
            )
        return forms
