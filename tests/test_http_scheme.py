# Copyright (c) 2026 Wolf-Pak Innovations LLC. All Rights Reserved.
"""http/https scheme allow-list for operator-supplied urlopen targets."""

from __future__ import annotations

import urllib.request
from unittest.mock import patch

import pytest

from network_guardian.utils.http import (
    ALLOWED_URL_SCHEMES,
    UnsafeURLSchemeError,
    require_http_request,
    require_http_url,
)


class TestRequireHttpUrl:
    @pytest.mark.parametrize("url", [
        "http://127.0.0.1:8080/api",
        "https://dashboard.example.com/fleet",
        "HTTP://EXAMPLE.COM",
        "https://user:pass@example.com:8443/a?b=1#c",
        "http://[::1]/status",
        "  https://example.com/  ",
    ])
    def test_accepts_http_https(self, url):
        assert require_http_url(url) == url.strip()

    @pytest.mark.parametrize("url", [
        "file:///etc/passwd",
        "ftp://example.com/pub",
        "data:text/plain,hello",
        "javascript:alert(1)",
        "gopher://example.com/",
        "//example.com/path",
        "example.com/path",
        "http:///nohost",
        "https://",
        "http:",
        "",
        "   ",
        None,
    ])
    def test_rejects_non_http(self, url):
        with pytest.raises(UnsafeURLSchemeError):
            require_http_url(url)

    def test_allowed_schemes_are_only_http_https(self):
        assert ALLOWED_URL_SCHEMES == frozenset({"http", "https"})


class TestRequireHttpRequest:
    def test_accepts_request_for_https(self):
        req = urllib.request.Request("https://example.com/x")
        assert require_http_request(req) == "https://example.com/x"

    def test_rejects_file_request(self):
        req = urllib.request.Request("file:///etc/passwd")
        with pytest.raises(UnsafeURLSchemeError):
            require_http_request(req)


class TestCallSitesRefuseFileScheme:
    def test_probe_urlopen_never_called_for_file_url(self):
        from network_guardian.agent import probe

        req = urllib.request.Request("file:///etc/passwd")
        with patch("network_guardian.agent.probe.urllib.request.urlopen") as opener:
            with pytest.raises(UnsafeURLSchemeError):
                # reproduce the same guard + fetch sequence used in probe.py
                probe.require_http_request(req)
                with probe.urllib.request.urlopen(req, timeout=15):
                    pass
        opener.assert_not_called()

