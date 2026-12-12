"""Tests for DNS retry, resolver failover, and failure diagnostics."""

import dns.exception
import dns.resolver

import checks


def test_dns_retries_then_succeeds_on_same_resolver(monkeypatch):
    calls = []

    def fake_query(name, rtype, server):
        calls.append(server)
        if len(calls) < 3:
            raise dns.exception.Timeout("temporary timeout")
        return ["record"]

    monkeypatch.setattr(checks, "_dns_resolver_candidates", lambda: ["system-dns"])
    monkeypatch.setattr(checks, "_dns_query_server", fake_query)
    monkeypatch.setattr(checks, "_DNS_RETRIES", 3)
    with checks._DNS_DIAGNOSTICS_LOCK:
        checks._DNS_DIAGNOSTICS.clear()

    assert checks._resolve("example.com", "TXT") == ["record"]
    assert calls == ["system-dns"] * 3
    assert checks._DNS_DIAGNOSTICS[-1]["status"] == "recovered"


def test_dns_falls_back_after_system_resolver_failure(monkeypatch):
    calls = []

    def fake_query(name, rtype, server):
        calls.append(server)
        if server == "system-dns":
            raise dns.exception.Timeout("system resolver timeout")
        return ["fallback-record"]

    monkeypatch.setattr(checks, "_dns_resolver_candidates", lambda: ["system-dns", "1.1.1.1"])
    monkeypatch.setattr(checks, "_dns_query_server", fake_query)
    monkeypatch.setattr(checks, "_DNS_RETRIES", 1)
    with checks._DNS_DIAGNOSTICS_LOCK:
        checks._DNS_DIAGNOSTICS.clear()

    assert checks._resolve("example.com", "TXT") == ["fallback-record"]
    assert calls == ["system-dns", "1.1.1.1"]
    assert checks._DNS_DIAGNOSTICS[-1]["status"] == "recovered"
    assert checks._DNS_DIAGNOSTICS[-1]["resolver"] == "1.1.1.1"


def test_dns_failure_remains_unknown_and_records_error(monkeypatch):
    def fake_query(name, rtype, server):
        raise dns.exception.Timeout("all resolvers timed out")

    monkeypatch.setattr(checks, "_dns_resolver_candidates", lambda: ["system-dns"])
    monkeypatch.setattr(checks, "_dns_query_server", fake_query)
    monkeypatch.setattr(checks, "_DNS_RETRIES", 2)
    with checks._DNS_DIAGNOSTICS_LOCK:
        checks._DNS_DIAGNOSTICS.clear()

    assert checks._resolve("example.com", "TXT") is None
    diagnostic = checks._DNS_DIAGNOSTICS[-1]
    assert diagnostic["status"] == "failed"
    assert diagnostic["error"] == "Timeout"
    assert len(diagnostic["attempts"]) == 2


def test_confirmed_negative_dns_answer_is_missing_not_transport_failure(monkeypatch):
    def fake_query(name, rtype, server):
        raise dns.resolver.NXDOMAIN

    monkeypatch.setattr(checks, "_dns_resolver_candidates", lambda: ["system-dns", "1.1.1.1"])
    monkeypatch.setattr(checks, "_dns_query_server", fake_query)
    with checks._DNS_DIAGNOSTICS_LOCK:
        checks._DNS_DIAGNOSTICS.clear()

    assert checks._resolve("no-such.example", "TXT") == []
    assert checks._DNS_DIAGNOSTICS == []


def test_no_configured_resolver_is_reported(monkeypatch):
    monkeypatch.setattr(checks, "_dns_resolver_candidates", lambda: [])
    with checks._DNS_DIAGNOSTICS_LOCK:
        checks._DNS_DIAGNOSTICS.clear()

    assert checks._resolve("example.com", "TXT") is None
    assert checks._DNS_DIAGNOSTICS[-1]["status"] == "resolver_unavailable"
