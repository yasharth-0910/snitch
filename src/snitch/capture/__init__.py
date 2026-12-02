"""Capture backends and pcap/pcapng reader."""

from __future__ import annotations

import sys

from snitch.capture.base import CaptureBackend, CaptureError


def make_capture(save_pcap: str | None = None, platform: str | None = None) -> CaptureBackend:
    """macOS -> pktap (kernel-stamped pids), Linux -> tcpdump any + /proc socket mapping."""
    platform = platform or sys.platform
    if platform == "darwin":
        from snitch.capture.macos_pktap import PktapCapture

        return PktapCapture(save_pcap)
    if platform.startswith("linux"):
        from snitch.capture.linux_proc import LinuxProcCapture

        return LinuxProcCapture(save_pcap)
    raise CaptureError(f"unsupported OS {platform!r}: snitch captures on macOS and Linux only")
