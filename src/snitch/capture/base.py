"""What every live capture backend (macOS pktap now, Linux /proc in M3) provides."""

from __future__ import annotations

from typing import Protocol

from snitch.models import RawPacket


class CaptureError(RuntimeError):
    """Capture could not start or died. The CLI maps this to exit code 2."""


class CaptureBackend(Protocol):
    pid: int | None  # helper process (tcpdump) to exclude from attribution

    def start(self) -> None:
        """Block until packets are actually being captured. Raise CaptureError if not."""

    def stop(self, drain: float = 0.25) -> list[RawPacket]:
        """Wait `drain` seconds for in-flight packets, end the capture, return everything."""
