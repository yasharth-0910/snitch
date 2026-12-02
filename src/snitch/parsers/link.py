"""Link-layer decoders: strip the L2 header and hand back an IP payload."""

from __future__ import annotations

import struct
from dataclasses import replace

from snitch.models import LinkFrame

DLT_NULL = 0
DLT_EN10MB = 1
DLT_RAW = 12
DLT_RAW_ALT = 101  # LINKTYPE_RAW
DLT_LOOP = 108  # DLT_NULL with network-order AF
DLT_LINUX_SLL = 113
DLT_PKTAP = 149  # Apple's DLT value
LINKTYPE_PKTAP = 258  # what libpcap writes into files for DLT_PKTAP
DLT_LINUX_SLL2 = 276

ETH_IPV4 = 0x0800
ETH_IPV6 = 0x86DD
_VLAN_TAGS = (0x8100, 0x88A8, 0x9100)
_AF_TO_ETH = {2: ETH_IPV4, 24: ETH_IPV6, 28: ETH_IPV6, 30: ETH_IPV6}

# struct pktap_header (xnu bsd/net/pktap.h), host byte order. Offsets checked in M2.
_PKTAP_MIN = 105  # through pth_ecomm
_PTH_DLT, _PTH_PID, _PTH_COMM, _PTH_EPID, _PTH_ECOMM = 8, 52, 56, 84, 88
_COMM_LEN = 17  # MAXCOMLEN + 1


def parse_link(linktype: int, data: bytes) -> LinkFrame | None:
    try:
        return _parse(linktype, bytes(data), depth=0)
    except (struct.error, IndexError, ValueError):
        return None


def _ip_by_version(data: bytes) -> LinkFrame | None:
    if not data:
        return None
    version = data[0] >> 4
    if version == 4:
        return LinkFrame(ETH_IPV4, data)
    if version == 6:
        return LinkFrame(ETH_IPV6, data)
    return None


def _ethertype(ethertype: int, payload: bytes) -> LinkFrame | None:
    return LinkFrame(ethertype, payload) if ethertype in (ETH_IPV4, ETH_IPV6) else None


def _parse(linktype: int, data: bytes, depth: int) -> LinkFrame | None:
    if linktype == DLT_EN10MB:
        if len(data) < 14:
            return None
        off, ethertype = 14, struct.unpack_from("!H", data, 12)[0]
        for _ in range(2):  # at most QinQ
            if ethertype not in _VLAN_TAGS or len(data) < off + 4:
                break
            ethertype = struct.unpack_from("!H", data, off + 2)[0]
            off += 4
        return _ethertype(ethertype, data[off:])

    if linktype in (DLT_NULL, DLT_LOOP):
        if len(data) < 4:
            return None
        if linktype == DLT_LOOP:
            af = struct.unpack_from("!I", data)[0]
        else:  # host order of the capturing machine; AF values are tiny, so guess
            af = struct.unpack_from("<I", data)[0]
            if af > 0xFFFF:
                af = struct.unpack_from(">I", data)[0]
        eth = _AF_TO_ETH.get(af)
        return LinkFrame(eth, data[4:]) if eth else None

    if linktype in (DLT_RAW, DLT_RAW_ALT):
        return _ip_by_version(data)

    if linktype == DLT_LINUX_SLL:
        if len(data) < 16:
            return None
        return _ethertype(struct.unpack_from("!H", data, 14)[0], data[16:])

    if linktype == DLT_LINUX_SLL2:
        if len(data) < 20:
            return None
        return _ethertype(struct.unpack_from("!H", data, 0)[0], data[20:])

    if linktype in (DLT_PKTAP, LINKTYPE_PKTAP) and depth == 0:
        return _parse_pktap(data)

    return None


def _cstr(raw: bytes) -> str | None:
    s = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return s or None


def _parse_pktap(data: bytes) -> LinkFrame | None:
    if len(data) < _PKTAP_MIN:
        return None
    for endian in ("<", ">"):
        hdr_len = struct.unpack_from(endian + "I", data)[0]
        if _PKTAP_MIN <= hdr_len <= len(data):
            break
    else:
        return None
    dlt = struct.unpack_from(endian + "I", data, _PTH_DLT)[0]
    inner = _parse(dlt, data[hdr_len:], depth=1)
    if inner is None:
        return None
    pid = struct.unpack_from(endian + "i", data, _PTH_PID)[0]
    epid = struct.unpack_from(endian + "i", data, _PTH_EPID)[0]
    return replace(
        inner,
        pid=pid if pid >= 0 else None,
        comm=_cstr(data[_PTH_COMM : _PTH_COMM + _COMM_LEN]),
        epid=epid if epid >= 0 else None,
        ecomm=_cstr(data[_PTH_ECOMM : _PTH_ECOMM + _COMM_LEN]),
    )
