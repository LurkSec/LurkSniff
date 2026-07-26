"""Privilege helpers — elevate for packet capture when needed."""

from __future__ import annotations

import os
import subprocess
import sys


ELEVATED_FLAG = "--elevated"


def is_privileged() -> bool:
    """True when the process can typically open a live capture handle."""
    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def ensure_privileged(argv: list[str] | None = None) -> int | None:
    """
    If not privileged, relaunch elevated and return an exit code for the parent.
    If already privileged (or elevation is skipped), return None so the caller continues.
    """
    args = list(sys.argv[1:] if argv is None else argv)

    if ELEVATED_FLAG in args or "--no-elevate" in args:
        return None
    if is_privileged():
        return None

    if os.name == "nt":
        return _elevate_windows(args)
    return _elevate_posix(args)


def _elevate_windows(args: list[str]) -> int:
    import ctypes

    params = subprocess.list2cmdline(["-m", "network_monitor", ELEVATED_FLAG, *args])
    print("[*] Administrator rights required for capture — requesting elevation…", flush=True)
    # SW_SHOWNORMAL = 1
    rc = int(
        ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            sys.executable,
            params,
            None,
            1,
        )
    )
    # ShellExecuteW returns >32 on success
    if rc <= 32:
        print(
            f"Elevation failed (ShellExecute code {rc}). "
            "Run an elevated terminal or approve the UAC prompt.",
            file=sys.stderr,
        )
        return 1
    # Parent exits; elevated child continues in a new console.
    return 0


def _elevate_posix(args: list[str]) -> int:
    print("[*] Root privileges required for capture — re-launching with sudo…", flush=True)
    cmd = ["sudo", "-E", sys.executable, "-m", "network_monitor", ELEVATED_FLAG, *args]
    try:
        os.execvp(cmd[0], cmd)
    except FileNotFoundError:
        print(
            "sudo not found. Re-run as root or grant CAP_NET_RAW / CAP_NET_ADMIN.",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        print(f"Could not elevate: {exc}", file=sys.stderr)
        return 1
    return 1
