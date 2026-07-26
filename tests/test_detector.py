"""Unit tests for network_monitor alert rules (no live capture required)."""

from __future__ import annotations

from types import SimpleNamespace

from network_monitor.detector import analyze_packet


def _tcp_packet(*, sport: int, dport: int, payload: bytes = b"", src="10.0.0.2", dst="10.0.0.1"):
    tcp = SimpleNamespace(sport=sport, dport=dport, payload=payload)
    ip = SimpleNamespace(src=src, dst=dst)
    layers = {"IP": ip, "TCP": tcp}

    class Pkt:
        def haslayer(self, name: str) -> bool:
            return name in layers

        def __getitem__(self, name: str):
            return layers[name]

    return Pkt()


def _dns_packet(*, qname: bytes, src="10.0.0.2", dst="1.1.1.1"):
    qd = SimpleNamespace(qname=qname)
    dns = SimpleNamespace(qr=0, qd=qd)
    udp = SimpleNamespace(sport=54321, dport=53)
    ip = SimpleNamespace(src=src, dst=dst)
    layers = {"IP": ip, "UDP": udp, "DNS": dns}

    class Pkt:
        def haslayer(self, name: str) -> bool:
            return name in layers

        def __getitem__(self, name: str):
            return layers[name]

    return Pkt()


def test_telnet_port_alerts() -> None:
    alerts = analyze_packet(_tcp_packet(sport=50000, dport=23, payload=b"\xff\xfd\x01"))
    kinds = {a.kind for a in alerts}
    assert "CLEARTEXT_TELNET" in kinds
    assert alerts[0].severity == "HIGH"


def test_http_get_alerts() -> None:
    payload = b"GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n"
    alerts = analyze_packet(_tcp_packet(sport=50001, dport=80, payload=payload))
    assert any(a.kind == "CLEARTEXT_HTTP" for a in alerts)


def test_https_port_without_http_banner_silent() -> None:
    # TLS ClientHello-ish bytes on 443 should not trip HTTP detector
    alerts = analyze_packet(_tcp_packet(sport=50002, dport=443, payload=b"\x16\x03\x01\x00\x01"))
    assert alerts == []


def test_long_dns_query_alerts() -> None:
    label = b"a" * 40
    qname = b".".join([label, label, label, b"tunnel.example.com."])
    alerts = analyze_packet(_dns_packet(qname=qname), dns_qname_warn=64, dns_qname_high=100)
    kinds = {a.kind for a in alerts}
    assert "DNS_TUNNEL_SUSPECT" in kinds or "DNS_LONG_QUERY" in kinds


def test_short_dns_quiet() -> None:
    alerts = analyze_packet(
        _dns_packet(qname=b"www.example.com."),
        dns_qname_warn=64,
        dns_qname_high=100,
    )
    assert alerts == []


def test_cleartext_dedupe() -> None:
    seen: set[tuple[str, str, str]] = set()
    pkt = _tcp_packet(sport=50000, dport=23, payload=b"\xff")
    first = analyze_packet(pkt, seen_cleartext=seen)
    second = analyze_packet(pkt, seen_cleartext=seen)
    assert first and not second
