"""TCP and UDP header decoding."""

from __future__ import annotations

import struct

from snitch.models import TransportSegment

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def parse_tcp(data: bytes) -> TransportSegment | None:
    data = bytes(data)
    if len(data) < 20:
        return None
    sport, dport, seq, _ack, off_flags = struct.unpack_from("!HHIIH", data)
    data_off = (off_flags >> 12) * 4
    if data_off < 20 or data_off > len(data):
        return None
    return TransportSegment("tcp", sport, dport, data[data_off:], off_flags & 0x1FF, seq)


def parse_udp(data: bytes) -> TransportSegment | None:
    data = bytes(data)
    if len(data) < 8:
        return None
    sport, dport, length = struct.unpack_from("!HHH", data)
    end = length if 8 <= length <= len(data) else len(data)
    return TransportSegment("udp", sport, dport, data[8:end])
