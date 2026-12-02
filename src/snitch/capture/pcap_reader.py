"""Streaming reader for classic pcap and pcapng (incl. Apple process-info extensions).

Works on any binary file-like object with .read(n), so the same code reads a file on disk
or tcpdump's stdout. A truncated tail (killed tcpdump) ends iteration cleanly; a header
that is not pcap/pcapng, or a block length that makes no sense, raises PcapError.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from typing import BinaryIO

from snitch.models import RawPacket

# Classic pcap magics, as the first 4 bytes appear on disk.
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}

BT_SHB = 0x0A0D0D0A
BT_IDB = 0x00000001
BT_SPB = 0x00000003
BT_EPB = 0x00000006
BT_APPLE_PIB = 0x80000001  # Apple Process Information Block

# Option codes. Apple values come from Apple's libpcap pcap-ng.h; M2 verifies them
# against real `tcpdump -i pktap` output on this machine.
OPT_END = 0
IF_TSRESOL = 9
PIB_NAME = 2
EPB_PIB_INDEX = 0x8001
EPB_E_PIB_INDEX = 0x8003

_SHB_MAGIC = struct.pack("<I", BT_SHB)  # palindrome, same either way
_MAX_BLOCK = 64 * 1024 * 1024


def empty_pcapng(linktype: int = 1, snaplen: int = 524288) -> bytes:
    """Smallest valid pcapng: one Section Header Block + one Interface Description Block.

    Used when a capture saw zero packets, so --save-pcap still produces a file that
    `snitch inspect` and Wireshark open (Apple tcpdump writes nothing at all in that case).
    """
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)  # BOM, v1.0, section length unknown
    idb_body = struct.pack("<HHI", linktype, 0, snaplen)
    return b"".join(
        struct.pack("<II", btype, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))
        for btype, body in ((BT_SHB, shb_body), (BT_IDB, idb_body))
    )


class PcapError(ValueError):
    pass


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    """Read n bytes, looping over short reads from pipes. Short result means EOF."""
    chunks, got = [], 0
    while got < n:
        chunk = stream.read(n - got)
        if not chunk:
            break
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def read_packets(stream: BinaryIO) -> Iterator[RawPacket]:
    magic = _read_exact(stream, 4)
    if len(magic) < 4:
        raise PcapError("empty or truncated capture file")
    if magic == _SHB_MAGIC:
        yield from _read_pcapng(stream)
    elif magic in _PCAP_MAGICS:
        yield from _read_classic(stream, *_PCAP_MAGICS[magic])
    else:
        raise PcapError(f"not a pcap/pcapng file (magic {magic.hex()})")


def _read_classic(stream: BinaryIO, endian: str, resolution: float) -> Iterator[RawPacket]:
    hdr = _read_exact(stream, 20)
    if len(hdr) < 20:
        raise PcapError("truncated pcap global header")
    network = struct.unpack(endian + "I", hdr[16:20])[0]
    linktype = network & 0xFFFF  # upper bits may carry FCS info
    rec_fmt = endian + "IIII"
    while True:
        rec = _read_exact(stream, 16)
        if len(rec) < 16:
            return
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(rec_fmt, rec)
        if incl_len > _MAX_BLOCK:
            raise PcapError(f"corrupt pcap record length {incl_len}")
        data = _read_exact(stream, incl_len)
        if len(data) < incl_len:
            return
        yield RawPacket(ts_sec + ts_frac * resolution, linktype, data, orig_len)


def _options(body: bytes, off: int, endian: str) -> Iterator[tuple[int, bytes]]:
    while off + 4 <= len(body):
        code, length = struct.unpack_from(endian + "HH", body, off)
        if code == OPT_END:
            return
        value = body[off + 4 : off + 4 + length]
        if len(value) < length:
            return
        yield code, value
        off += 4 + ((length + 3) & ~3)


def _tsresol(value: bytes) -> float:
    if not value:
        return 1e-6
    v = value[0]
    return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0**-v


def _cstr(value: bytes) -> str:
    return value.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _read_pcapng(stream: BinaryIO) -> Iterator[RawPacket]:
    endian = "<"
    interfaces: list[tuple[int, int, float]] = []  # (linktype, snaplen, ts resolution)
    procs: list[tuple[int, str | None]] = []  # Apple PIBs, in section order
    first = True
    while True:
        if first:
            head = _SHB_MAGIC + _read_exact(stream, 4)
            first = False
        else:
            head = _read_exact(stream, 8)
        if len(head) < 8:
            return

        if head[:4] == _SHB_MAGIC:
            bom = _read_exact(stream, 4)
            if len(bom) < 4:
                return
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError("bad pcapng byte-order magic")
            total = struct.unpack(endian + "I", head[4:8])[0]
            if total < 28 or total % 4 or total > _MAX_BLOCK:
                raise PcapError(f"corrupt pcapng section header length {total}")
            if len(_read_exact(stream, total - 12)) < total - 12:
                return
            interfaces, procs = [], []
            continue

        btype, total = struct.unpack(endian + "II", head)
        if total < 12 or total % 4 or total > _MAX_BLOCK:
            raise PcapError(f"corrupt pcapng block length {total}")
        rest = _read_exact(stream, total - 8)
        if len(rest) < total - 8:
            return
        body = rest[:-4]

        if btype == BT_IDB and len(body) >= 8:
            linktype, _, snaplen = struct.unpack_from(endian + "HHI", body)
            resol = 1e-6
            for code, value in _options(body, 8, endian):
                if code == IF_TSRESOL:
                    resol = _tsresol(value)
            interfaces.append((linktype, snaplen, resol))

        elif btype == BT_APPLE_PIB and len(body) >= 4:
            pid = struct.unpack_from(endian + "I", body)[0]
            name = None
            for code, value in _options(body, 4, endian):
                if code == PIB_NAME:
                    name = _cstr(value)
            procs.append((pid, name))

        elif btype == BT_EPB and len(body) >= 20:
            if_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack_from(endian + "IIIII", body)
            if if_id >= len(interfaces):
                continue
            linktype, _, resol = interfaces[if_id]
            data = body[20 : 20 + cap_len]
            pid = comm = epid = ecomm = None
            for code, value in _options(body, 20 + ((cap_len + 3) & ~3), endian):
                if code in (EPB_PIB_INDEX, EPB_E_PIB_INDEX) and len(value) >= 4:
                    idx = struct.unpack_from(endian + "I", value)[0]
                    if idx < len(procs):
                        if code == EPB_PIB_INDEX:
                            pid, comm = procs[idx]
                        else:
                            epid, ecomm = procs[idx]
            yield RawPacket(
                ((ts_hi << 32) | ts_lo) * resol, linktype, data, orig_len, pid, comm, epid, ecomm
            )

        elif btype == BT_SPB and len(body) >= 4 and interfaces:
            linktype, snaplen, _ = interfaces[0]
            orig_len = struct.unpack_from(endian + "I", body)[0]
            cap = min(orig_len, snaplen or orig_len, len(body) - 4)
            yield RawPacket(0.0, linktype, body[4 : 4 + cap], orig_len)
