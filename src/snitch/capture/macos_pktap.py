"""macOS live capture: tcpdump on the pktap pseudo-interface, streamed as pcapng.

Verified on macOS 26 / tcpdump 4.99.1 (Apple 158): the stream is pcapng with link type
EN10MB per interface. Process info lives in Apple Process Information Blocks (0x80000001)
and each Enhanced Packet Block points at them with option 0x8001 (pid) / 0x8003 (epid),
so packets arrive already attributed and poll() has nothing to do.
"""

from __future__ import annotations

from snitch.capture.base import TcpdumpCapture

# -P (--apple-pcapng) pins the pcapng format the reader was verified against.
TCPDUMP_CMD = ["tcpdump", "-i", "pktap,all", "-k", "NP", "-P", "-U", "-w", "-"]


class PktapCapture(TcpdumpCapture):
    DEFAULT_CMD = TCPDUMP_CMD
