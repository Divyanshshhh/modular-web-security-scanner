from __future__ import annotations

from urllib.parse import urlparse, urlunparse


def normalize_url(raw: str) -> str:
    """Turn user input into a clean http(s) URL, or raise ValueError."""
    raw = raw.strip()
    if not raw:
        raise ValueError("URL is empty.")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlparse(raw)
    try:
        parts.port  # noqa: B018 (accessing it validates the port number)
    except ValueError:
        raise ValueError(f"'{raw}' has an invalid port.") from None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"'{raw}' is not a valid http or https URL.")
    return urlunparse((parts.scheme, parts.netloc, parts.path or "/", "", parts.query, ""))


def origin(url: str) -> str:
    parts = urlparse(url)
    return f"{parts.scheme}://{parts.netloc}"


def same_origin(a: str, b: str) -> bool:
    return origin(a).lower() == origin(b).lower()
