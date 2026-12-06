# Copyright (c) 2026 Wolf-Pak Innovations LLC. All Rights Reserved.
# Proprietary and confidential. Unauthorized use, reproduction,
# or distribution is strictly prohibited. See LICENSE for terms.
"""Scheme allow-list for operator-supplied URLs passed to ``urllib.request``.

``urllib.request.urlopen`` will happily fetch ``file:``, ``ftp:``, ``data:``
and custom schemes.  Every operator-supplied base-station, dashboard or
proxy URL must pass :func:`require_http_url` before it is fetched.
"""

from __future__ import annotations

import urllib.parse
import urllib.request
from typing import Any

ALLOWED_URL_SCHEMES = frozenset({"http", "https"})


class UnsafeURLSchemeError(ValueError):
    """Raised when a URL is not ``http`` or ``https`` and must not be fetched."""


def require_http_url(url: str | None) -> str:
    """Return *url* if it is a well-formed ``http`` or ``https`` URL.

    Rejects empty values, missing hosts, scheme-relative URLs (``//host``),
    and any scheme other than ``http`` / ``https`` (``file:``, ``ftp:``,
    ``data:``, ``javascript:``, ...).
    """
    if url is None or not str(url).strip():
        raise UnsafeURLSchemeError("URL is empty")
    text = str(url).strip()
    parsed = urllib.parse.urlparse(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        shown = scheme or "(none)"
        raise UnsafeURLSchemeError(
            f"Refused URL scheme {shown!r}: only http and https are allowed"
        )
    if not parsed.netloc:
        raise UnsafeURLSchemeError("URL is missing a host")
    return text


def require_http_request(req_or_url: Any) -> str:
    """Validate a URL string or a :class:`urllib.request.Request`."""
    if isinstance(req_or_url, urllib.request.Request):
        return require_http_url(req_or_url.full_url)
    return require_http_url(str(req_or_url))
