"""Alert rules for cleartext protocols and suspicious DNS."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

# scapy types are duck-typed at runtime; keep analysis import-light for tests.
HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"HTTP/1.",
)

TELNET_IAC = 255  # Telnet Interpret As Command
DNS_LABEL_RE = re.compile(rb"(?:[\x01-\x3f][A-Za-z0-9_-]+)+")


@dataclass(frozen=True)
class Alert:
    kind: str
    severity: str
    summary: str
    detail: str
    src: str
    dst: str

    def format_line(self) -> str:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        return (
            f"[{ts}] {self.severity:<7} {self.kind:<18} "
            f"{self.src} -> {self.dst}  |  {self.summary}"
            + (f"  ({self.detail})" if self.detail else "")
        )


def _endpoint(ip: str | None, port: int | None) -> str:
    if ip is None:
        return "?"
    if port is None:
        return ip
    return f"{ip}:{port}"


def analyze_packet(
    packet: Any,
    *,
    dns_qname_warn: int = 64,
    dns_qname_high: int = 100,
    seen_cleartext: set[tuple[str, str, str]] | None = None,
) -> list[Alert]:
    """Return zero or more alerts for a single packet. Never modifies traffic."""
    alerts: list[Alert] = []

    if not hasattr(packet, "haslayer"):
        return alerts

    ip_src = ip_dst = None
    if packet.haslayer("IP"):
        ip_src = str(packet["IP"].src)
        ip_dst = str(packet["IP"].dst)
    elif packet.haslayer("IPv6"):
        ip_src = str(packet["IPv6"].src)
        ip_dst = str(packet["IPv6"].dst)

    sport = dport = None
    if packet.haslayer("TCP"):
        sport = int(packet["TCP"].sport)
        dport = int(packet["TCP"].dport)
        payload = bytes(packet["TCP"].payload) if packet["TCP"].payload else b""
        alerts.extend(
            _check_cleartext_tcp(
                ip_src,
                ip_dst,
                sport,
                dport,
                payload,
                seen_cleartext,
            )
        )
    elif packet.haslayer("UDP"):
        sport = int(packet["UDP"].sport)
        dport = int(packet["UDP"].dport)

    if packet.haslayer("DNS"):
        alerts.extend(
            _check_dns(
                packet["DNS"],
                ip_src,
                ip_dst,
                sport,
                dport,
                dns_qname_warn=dns_qname_warn,
                dns_qname_high=dns_qname_high,
            )
        )

    return alerts


def _check_cleartext_tcp(
    ip_src: str | None,
    ip_dst: str | None,
    sport: int,
    dport: int,
    payload: bytes,
    seen: set[tuple[str, str, str]] | None,
) -> list[Alert]:
    alerts: list[Alert] = []
    src = _endpoint(ip_src, sport)
    dst = _endpoint(ip_dst, dport)

    # Telnet: destination or source port 23, or IAC sequences in payload
    if dport == 23 or sport == 23 or (payload and payload[0] == TELNET_IAC):
        key = ("telnet", src, dst)
        if seen is None or key not in seen:
            if seen is not None:
                seen.add(key)
            alerts.append(
                Alert(
                    kind="CLEARTEXT_TELNET",
                    severity="HIGH",
                    summary="Telnet traffic (credentials travel in the clear)",
                    detail=f"tcp/{dport if dport == 23 else sport}",
                    src=src,
                    dst=dst,
                )
            )

    # FTP control channel
    if dport == 21 or sport == 21:
        key = ("ftp", src, dst)
        if seen is None or key not in seen:
            if seen is not None:
                seen.add(key)
            alerts.append(
                Alert(
                    kind="CLEARTEXT_FTP",
                    severity="HIGH",
                    summary="FTP control channel (often unencrypted auth)",
                    detail="tcp/21",
                    src=src,
                    dst=dst,
                )
            )

    # HTTP on 80 / 8080, or method banner anywhere in early payload
    httpish_port = dport in {80, 8080, 8000} or sport in {80, 8080, 8000}
    looks_http = any(payload.startswith(m) or m in payload[:64] for m in HTTP_METHODS)
    if payload and (httpish_port or looks_http) and looks_http:
        key = ("http", src, dst)
        if seen is None or key not in seen:
            if seen is not None:
                seen.add(key)
            preview = payload.split(b"\r\n", 1)[0][:80].decode("latin-1", errors="replace")
            alerts.append(
                Alert(
                    kind="CLEARTEXT_HTTP",
                    severity="MEDIUM",
                    summary="Unencrypted HTTP request/response",
                    detail=preview,
                    src=src,
                    dst=dst,
                )
            )

    return alerts


def _check_dns(
    dns: Any,
    ip_src: str | None,
    ip_dst: str | None,
    sport: int | None,
    dport: int | None,
    *,
    dns_qname_warn: int,
    dns_qname_high: int,
) -> list[Alert]:
    alerts: list[Alert] = []
    # Only inspect queries (qr == 0)
    qr = int(getattr(dns, "qr", 0))
    if qr != 0:
        return alerts

    qname = _dns_qname(dns)
    if not qname:
        return alerts

    length = len(qname)
    label_count = qname.count(".") + 1 if qname else 0
    src = _endpoint(ip_src, sport)
    dst = _endpoint(ip_dst, dport)

    if length >= dns_qname_high or (length >= dns_qname_warn and label_count >= 8):
        severity = "HIGH" if length >= dns_qname_high else "MEDIUM"
        alerts.append(
            Alert(
                kind="DNS_TUNNEL_SUSPECT",
                severity=severity,
                summary="Unusually long / deep DNS query (possible tunneling)",
                detail=f"qname_len={length} labels={label_count} name={qname[:120]}",
                src=src,
                dst=dst,
            )
        )
    elif length >= dns_qname_warn:
        alerts.append(
            Alert(
                kind="DNS_LONG_QUERY",
                severity="LOW",
                summary="Long DNS query name (watch for baseline drift)",
                detail=f"qname_len={length} name={qname[:120]}",
                src=src,
                dst=dst,
            )
        )

    return alerts


def _dns_qname(dns: Any) -> str:
    qd = getattr(dns, "qd", None)
    if qd is None:
        return ""
    # scapy may give a single DNSQR or a list-like
    first = qd
    if hasattr(qd, "__iter__") and not hasattr(qd, "qname"):
        try:
            first = next(iter(qd))
        except StopIteration:
            return ""
    raw = getattr(first, "qname", b"")
    if isinstance(raw, (bytes, bytearray, memoryview)):
        text = bytes(raw).decode("utf-8", errors="replace").rstrip(".")
        return text
    return str(raw).rstrip(".")
