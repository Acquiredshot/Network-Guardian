# Copyright (c) 2026 Wolf-Pak Innovations LLC. All Rights Reserved.
"""/api/wifi/scan must enforce the same CSRF header as other state-changing POSTs."""

from __future__ import annotations

import asyncio
import json
import socket

import pytest

from network_guardian.config import Config
from network_guardian.core.engine import Engine
from network_guardian.interface.dashboard import Dashboard


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _http(port: int, method: str, path: str, headers: dict[str, str] | None = None,
                body: bytes = b"") -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    hdrs = {"Host": "127.0.0.1", "Connection": "close", **(headers or {})}
    if body:
        hdrs["Content-Length"] = str(len(body))
    req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
    writer.write(req.encode() + b"\r\n" + body)
    await writer.drain()
    raw = await asyncio.wait_for(reader.read(), timeout=10)
    writer.close()
    head, _, payload = raw.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    status = int(lines[0].split()[1])
    out_headers = {k.lower(): v for k, v in (ln.split(": ", 1) for ln in lines[1:] if ": " in ln)}
    return status, out_headers, payload


@pytest.fixture
async def dashboard(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("NG_BOOTSTRAP_ADMIN_PASSWORD", "Test!Passw0rd-123456")
    monkeypatch.chdir(tmp_path)
    calls: list[int] = []

    async def fake_scan(self):  # never touch real radios in tests
        calls.append(1)
        return self._json_response({"ok": True, "count": 0, "networks": []})

    monkeypatch.setattr(Dashboard, "_api_wifi_scan", fake_scan)
    port = _free_port()
    dash = Dashboard(Engine(Config()), host="127.0.0.1", port=port)
    await dash.start()
    try:
        yield port, calls
    finally:
        await dash.stop()


async def _login(port: int) -> str:
    body = json.dumps({"username": "admin", "password": "Test!Passw0rd-123456"}).encode()
    status, headers, _ = await _http(
        port, "POST", "/api/auth/login",
        {"X-Requested-With": "XMLHttpRequest", "Content-Type": "application/json"}, body)
    assert status == 200
    cookie = headers["set-cookie"].split(";", 1)[0]
    return cookie


async def test_wifi_scan_without_csrf_header_is_forbidden(dashboard):
    port, calls = dashboard
    cookie = await _login(port)
    status, _, _ = await _http(port, "POST", "/api/wifi/scan", {"Cookie": cookie})
    assert status == 403
    assert calls == []


async def test_wifi_scan_with_csrf_header_runs(dashboard):
    port, calls = dashboard
    cookie = await _login(port)
    status, _, payload = await _http(
        port, "POST", "/api/wifi/scan",
        {"Cookie": cookie, "X-Requested-With": "XMLHttpRequest"})
    assert status == 200
    assert json.loads(payload)["ok"] is True
    assert calls == [1]


async def test_wifi_scan_requires_session_even_with_header(dashboard):
    port, calls = dashboard
    status, _, _ = await _http(
        port, "POST", "/api/wifi/scan", {"X-Requested-With": "XMLHttpRequest"})
    assert status == 401
    assert calls == []


async def test_wifi_scan_get_not_allowed(dashboard):
    port, calls = dashboard
    cookie = await _login(port)
    status, _, _ = await _http(port, "GET", "/api/wifi/scan", {"Cookie": cookie})
    assert status == 405
    assert calls == []
