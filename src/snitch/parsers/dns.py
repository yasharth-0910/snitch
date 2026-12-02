"""RFC 1035 DNS message decoding (questions + A/AAAA/CNAME answers)."""

from __future__ import annotations

import ipaddress
import struct

from snitch.models import DNSAnswer, DNSMessage, DNSQuestion

TYPE_A, TYPE_CNAME, TYPE_AAAA = 1, 5, 28
QTYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
    33: "SRV", 35: "NAPTR", 64: "SVCB", 65: "HTTPS", 255: "ANY",
}
MAX_JUMPS = 16  # compression pointers followed per name; stops 0xC0 loops
_MAX_NAME = 255
_MAX_RECORDS = 64


def qtype_name(qtype: int) -> str:
    """Mnemonic for a query type, RFC 3597 style TYPE<n> for anything unlisted."""
    return QTYPE_NAMES.get(qtype, f"TYPE{qtype}")


def read_name(buf: bytes, off: int) -> tuple[str, int] | None:
    """Decode a (possibly compressed) name at off. Returns (name, offset after it)."""
    labels: list[str] = []
    jumps, total, resume = 0, 0, None
    while True:
        if off >= len(buf):
            return None
        n = buf[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                return None
            jumps += 1
            if jumps > MAX_JUMPS:
                return None
            if resume is None:
                resume = off + 2
            off = ((n & 0x3F) << 8) | buf[off + 1]
            continue
        if n & 0xC0:  # 0x40 / 0x80 label types are reserved
            return None
        total += n + 1
        if total > _MAX_NAME or off + 1 + n > len(buf):
            return None
        labels.append(buf[off + 1 : off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels).lower(), resume if resume is not None else off


def parse_dns(data: bytes) -> DNSMessage | None:
    buf = bytes(data)
    if len(buf) < 12:
        return None
    msg_id, flags, qdcount, ancount = struct.unpack_from("!HHHH", buf)
    if qdcount == 0 or qdcount > _MAX_RECORDS:
        return None

    off = 12
    questions: list[DNSQuestion] = []
    for _ in range(qdcount):
        got = read_name(buf, off)
        if got is None or got[1] + 4 > len(buf):
            break
        name, off = got
        questions.append(DNSQuestion(name, struct.unpack_from("!H", buf, off)[0]))
        off += 4
    if not questions:
        return None

    answers: list[DNSAnswer] = []
    for _ in range(min(ancount, _MAX_RECORDS)):  # partial results on truncation
        got = read_name(buf, off)
        if got is None or got[1] + 10 > len(buf):
            break
        name, off = got
        rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", buf, off)
        off += 10
        if off + rdlen > len(buf):
            break
        rdata = buf[off : off + rdlen]
        if rtype == TYPE_A and rdlen == 4:
            answers.append(DNSAnswer(name, rtype, str(ipaddress.IPv4Address(rdata))))
        elif rtype == TYPE_AAAA and rdlen == 16:
            answers.append(DNSAnswer(name, rtype, str(ipaddress.IPv6Address(rdata))))
        elif rtype == TYPE_CNAME and (target := read_name(buf, off)) is not None:
            answers.append(DNSAnswer(name, rtype, target[0]))
        off += rdlen

    return DNSMessage(msg_id, bool(flags & 0x8000), tuple(questions), tuple(answers))
