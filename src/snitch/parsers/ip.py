"""IPv4 / IPv6 header decoding and destination scope classification."""

from __future__ import annotations

import ipaddress
import struct

from snitch.models import IPPacket

# IPv6 extension headers we step over: hop-by-hop, routing, fragment, AH, dest-opts.
_V6_EXT = {0, 43, 44, 51, 60}
_MAX_EXT = 8


def parse_ip(data: bytes) -> IPPacket | None:
    try:
        data = bytes(data)
        if not data:
            return None
        version = data[0] >> 4
        if version == 4:
            return _ipv4(data)
        if version == 6:
            return _ipv6(data)
    except (struct.error, IndexError, ValueError):
        pass
    return None


def _ipv4(data: bytes) -> IPPacket | None:
    if len(data) < 20:
        return None
    ihl = (data[0] & 0x0F) * 4
    total_len, frag, proto = struct.unpack_from("!H2xH1xB", data, 2)
    if ihl < 20 or len(data) < ihl:
        return None
    end = total_len if ihl <= total_len <= len(data) else len(data)  # 0 under TSO
    return IPPacket(
        4,
        str(ipaddress.IPv4Address(data[12:16])),
        str(ipaddress.IPv4Address(data[16:20])),
        proto,
        data[ihl:end],
        fragment=(frag & 0x1FFF) != 0,
    )


def _ipv6(data: bytes) -> IPPacket | None:
    if len(data) < 40:
        return None
    payload_len, nxt = struct.unpack_from("!HB", data, 4)
    end = 40 + payload_len if 0 < payload_len <= len(data) - 40 else len(data)
    off, fragment = 40, False
    for _ in range(_MAX_EXT):
        if nxt not in _V6_EXT:
            break
        if off + 8 > end:
            return None
        if nxt == 44:  # fragment header is fixed 8 bytes
            fragment = (struct.unpack_from("!H", data, off + 2)[0] >> 3) != 0
            ext_len = 8
        elif nxt == 51:  # AH counts 4-byte units, minus 2
            ext_len = (data[off + 1] + 2) * 4
        else:
            ext_len = (data[off + 1] + 1) * 8
        nxt = data[off]
        off += ext_len
    else:
        return None
    if off > end:
        return None
    return IPPacket(
        6,
        str(ipaddress.IPv6Address(data[8:24])),
        str(ipaddress.IPv6Address(data[24:40])),
        nxt,
        data[off:end],
        fragment=fragment,
    )


def classify(addr: str) -> str:
    """loopback | link_local | multicast | private | public"""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "public"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    # Anything not globally routable (RFC1918, ULA, CGNAT, broadcast) stays on-site.
    return "public" if ip.is_global else "private"
