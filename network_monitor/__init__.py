"""Passive local traffic anomaly detector for lab / educational analysis."""

from network_monitor.detector import analyze_packet
from network_monitor.capture import run_capture

__all__ = ["analyze_packet", "run_capture"]
