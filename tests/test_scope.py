"""Tests for the authorization scope gate (shared/scope.py).

These cover the safety-critical behavior: no scope / no auth => refuse,
out-of-scope targets => refuse, oversized scope => refuse unless opted in.
Run from the repo root:  python -m pytest tests/
"""
import pytest

from shared.scope import Scope, ScopeError, resolve_scope


def test_parse_cidr_and_host():
    s = Scope.parse("10.20.30.0/24, 10.20.40.5")
    assert s.contains("10.20.30.1")
    assert s.contains("10.20.40.5")
    assert not s.contains("10.20.31.1")


def test_require_raises_out_of_scope():
    s = Scope.parse("192.168.1.0/24")
    s.require("192.168.1.50")  # in scope: no raise
    with pytest.raises(ScopeError):
        s.require("8.8.8.8")


def test_empty_scope_rejected():
    with pytest.raises(ScopeError):
        Scope.parse("")


def test_invalid_entry_rejected():
    with pytest.raises(ScopeError):
        Scope.parse("not-an-ip")


def test_oversized_scope_rejected_without_optin():
    with pytest.raises(ScopeError):
        Scope.parse("10.0.0.0/8")
    # Opt-in allows it.
    s = Scope.parse("10.0.0.0/8", allow_large=True)
    assert s.size() == 16777216


def test_resolve_requires_authorization(monkeypatch):
    monkeypatch.delenv("ICS_SCAN_AUTHORIZED", raising=False)
    monkeypatch.delenv("ICS_SCAN_SCOPE", raising=False)
    with pytest.raises(ScopeError):
        resolve_scope("10.0.0.0/24", authorized=False)


def test_resolve_requires_scope(monkeypatch):
    monkeypatch.delenv("ICS_SCAN_SCOPE", raising=False)
    with pytest.raises(ScopeError):
        resolve_scope(None, authorized=True)


def test_resolve_happy_path():
    s = resolve_scope("172.16.5.0/24", authorized=True)
    assert s.contains("172.16.5.10")


def test_hosts_excludes_network_and_broadcast():
    s = Scope.parse("192.168.0.0/30")  # .0 net, .3 bcast, usable .1/.2
    hosts = [str(h) for h in s.hosts()]
    assert hosts == ["192.168.0.1", "192.168.0.2"]
