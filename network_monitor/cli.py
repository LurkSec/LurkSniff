"""Command-line interface for Network Traffic Monitor."""

from __future__ import annotations

import argparse
import sys

from network_monitor.elevate import ELEVATED_FLAG, ensure_privileged, is_privileged


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    # Strip internal flag before argparse so users never see it as a required option.
    parse_argv = [a for a in raw if a != ELEVATED_FLAG]

    parser = _build_parser()
    args = parser.parse_args(parse_argv)

    if args.command is None:
        parser.print_help()
        return 1

    if args.command == "watch" and not args.no_elevate:
        elevated = ensure_privileged(raw if argv is None else raw)
        if elevated is not None:
            return elevated

    handlers = {
        "watch": _cmd_watch,
        "ifaces": _cmd_ifaces,
    }
    try:
        return handlers[args.command](args)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network-monitor",
        description=(
            "Passive network traffic monitor (scapy). "
            "Alerts on cleartext protocols and unusual DNS patterns; never blocks or modifies traffic."
        ),
    )
    sub = parser.add_subparsers(dest="command")

    watch = sub.add_parser(
        "watch",
        help="Capture the local interface and print anomaly alerts",
    )
    watch.add_argument(
        "-i",
        "--iface",
        default=None,
        help="Capture interface (default: scapy/OS default)",
    )
    watch.add_argument(
        "-f",
        "--filter",
        default="tcp or udp port 53",
        help='BPF filter (default: "tcp or udp port 53")',
    )
    watch.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Stop after N packets (0 = run until Ctrl-C)",
    )
    watch.add_argument(
        "--dns-warn",
        type=int,
        default=64,
        metavar="N",
        help="Alert when DNS qname length >= N (default: 64)",
    )
    watch.add_argument(
        "--dns-high",
        type=int,
        default=100,
        metavar="N",
        help="Raise severity when DNS qname length >= N (default: 100)",
    )
    watch.add_argument(
        "--no-dedupe",
        action="store_true",
        help="Alert on every cleartext packet (default: once per flow)",
    )
    watch.add_argument(
        "--no-elevate",
        action="store_true",
        help="Do not request admin/root (will fail if capture needs elevation)",
    )

    ifaces = sub.add_parser("ifaces", help="List interfaces scapy can see")
    return parser


def _cmd_watch(args: argparse.Namespace) -> int:
    from network_monitor.capture import run_capture

    if is_privileged():
        print("[*] Running with elevated privileges", flush=True)
    else:
        print(
            "[!] Not elevated — capture may fail without admin/root",
            file=sys.stderr,
            flush=True,
        )

    return run_capture(
        iface=args.iface,
        bpf_filter=args.filter,
        count=args.count,
        dns_qname_warn=args.dns_warn,
        dns_qname_high=args.dns_high,
        dedupe_cleartext=not args.no_dedupe,
    )


def _cmd_ifaces(_args: argparse.Namespace) -> int:
    try:
        from scapy.all import conf, get_if_list  # type: ignore
    except ImportError:
        print("scapy is required. Install with: pip install -e .", file=sys.stderr)
        return 1

    try:
        print("Available interfaces:")
        for name in get_if_list():
            mark = " (default)" if str(name) == str(conf.iface) else ""
            print(f"  - {name}{mark}")
        if conf.iface:
            print(f"\nDefault: {conf.iface}")
    except Exception as exc:
        print(f"Could not list interfaces: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
