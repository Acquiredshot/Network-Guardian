# Copyright (c) 2026 Wolf-Pak Innovations LLC. All Rights Reserved.
"""Regression tests for the 2026-12 health-check security fixes."""

from __future__ import annotations

import inspect

import pytest

from network_guardian.interface.dashboard import Dashboard, _safe_next


class TestSafeNext:
    @pytest.mark.parametrize("path,expected", [
        ("/ids", "/ids"),
        ("/fleet/agent-1", "/fleet/agent-1"),
        ("//evil.com", "/"),
        ("https://evil.com/", "/"),
        ("/\\evil.com", "/"),
        ("/ids\rSet-Cookie: x=1", "/idsSet-Cookie: x=1"),
        ("/ids\nX: y", "/idsX: y"),
        ("", "/"),
    ])
    def test_sanitises(self, path, expected):
        out = _safe_next(path)
        assert out == expected
        assert "\r" not in out and "\n" not in out


class TestEventFabricAuth:
    def test_loopback_allowed_without_token(self, monkeypatch):
        monkeypatch.delenv("NG_EVENT_FABRIC_TOKEN", raising=False)
        assert Dashboard._event_fabric_authorized({}, "127.0.0.1")
        assert Dashboard._event_fabric_authorized({}, "::1")

    def test_remote_refused_without_token(self, monkeypatch):
        monkeypatch.delenv("NG_EVENT_FABRIC_TOKEN", raising=False)
        assert not Dashboard._event_fabric_authorized({}, "192.168.1.50")
        assert not Dashboard._event_fabric_authorized({}, "unknown")

    def test_token_required_when_configured(self, monkeypatch):
        monkeypatch.setenv("NG_EVENT_FABRIC_TOKEN", "s3cret")
        assert not Dashboard._event_fabric_authorized({}, "127.0.0.1")
        assert not Dashboard._event_fabric_authorized(
            {"x-event-fabric-token": "wrong"}, "127.0.0.1")
        assert Dashboard._event_fabric_authorized(
            {"x-event-fabric-token": "s3cret"}, "10.0.0.5")
        assert Dashboard._event_fabric_authorized(
            {"authorization": "Bearer s3cret"}, "10.0.0.5")


class TestWifiScanRouting:
    def test_async_handler_not_in_sync_route_table(self):
        src = inspect.getsource(Dashboard._route)
        assert '"/api/wifi/scan"' not in src
        assert inspect.iscoroutinefunction(Dashboard._api_wifi_scan)

    def test_handle_client_awaits_wifi_scan(self):
        src = inspect.getsource(Dashboard._handle_client)
        assert "await self._api_wifi_scan()" in src


def test_fetch_patches_verifies_tls_by_default(monkeypatch):
    import fetch_patches
    monkeypatch.delenv("NG_TLS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("NG_INSECURE_TLS", raising=False)
    assert fetch_patches._tls_verify() is True
    monkeypatch.setenv("NG_TLS_CA_BUNDLE", "/etc/ca.pem")
    assert fetch_patches._tls_verify() == "/etc/ca.pem"
