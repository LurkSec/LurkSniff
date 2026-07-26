"""Passive packet capture loop (scapy). Observe only — never inject or drop."""

from __future__ import annotations

import sys
from typing import Any, Callable

from network_monitor.detector import Alert, analyze_packet


def run_capture(
    *,
    iface: str | None = None,
    bpf_filter: str = "tcp or udp port 53",
    count: int = 0,
    dns_qname_warn: int = 64,
    dns_qname_high: int = 100,
    dedupe_cleartext: bool = True,
    on_alert: Callable[[Alert], None] | None = None,
) -> int:
    """
    Capture until interrupted (or `count` packets if > 0).
    Returns 0 on clean stop, 1 on setup failure, 130 on Ctrl-C path already handled by caller.
    """
    try:
        from scapy.all import sniff  # type: ignore
        from scapy.error import Scapy_Exception  # type: ignore
    except ImportError:
        print(
            "scapy is required. Install with: pip install -e .",
            file=sys.stderr,
        )
        return 1

    seen: set[tuple[str, str, str]] | None = set() if dedupe_cleartext else None
    emit = on_alert or (lambda alert: print(alert.format_line(), flush=True))
    stats = {"packets": 0, "alerts": 0}

    def _handle(packet: Any) -> None:
        stats["packets"] += 1
        for alert in analyze_packet(
            packet,
            dns_qname_warn=dns_qname_warn,
            dns_qname_high=dns_qname_high,
            seen_cleartext=seen,
        ):
            stats["alerts"] += 1
            emit(alert)

    print("[*] Network Traffic Monitor starting", flush=True)
    print(f"[*] iface={iface or 'default'}  filter={bpf_filter!r}", flush=True)
    print(
        f"[*] DNS thresholds: warn>={dns_qname_warn} high>={dns_qname_high} chars",
        flush=True,
    )
    print("[*] Alerts only — traffic is not blocked or modified. Ctrl-C to stop.", flush=True)
    print("-" * 72, flush=True)

    try:
        sniff(
            iface=iface,
            filter=bpf_filter,
            prn=_handle,
            store=False,
            count=count if count > 0 else 0,
        )
    except PermissionError:
        print(
            "Permission denied capturing packets. "
            "On Windows run an elevated terminal / install Npcap; "
            "on Linux use sudo or grant CAP_NET_RAW.",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        print(f"Capture failed: {exc}", file=sys.stderr)
        return 1
    except Scapy_Exception as exc:
        print(f"Scapy error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass

    print("-" * 72, flush=True)
    print(
        f"[*] Stopped. packets={stats['packets']} alerts={stats['alerts']}",
        flush=True,
    )
    return 0
