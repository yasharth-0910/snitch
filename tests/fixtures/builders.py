"""Deterministic wire-byte builders for tests. Checksums are left zero; parsers ignore them."""

from __future__ import annotations

import ipaddress
import struct

ACK, PSH, SYN = 0x10, 0x08, 0x02


# --- L4 / L3 -------------------------------------------------------------------------------

def tcp(sport: int, dport: int, payload: bytes = b"", flags: int = ACK | PSH, seq: int = 1000,
        options: bytes = b"") -> bytes:
    off = (20 + len(options)) // 4
    return struct.pack("!HHIIHHHH", sport, dport, seq, 0, (off << 12) | flags, 65535, 0, 0) \
        + options + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, options: bytes = b"",
         frag_offset: int = 0) -> bytes:
    ihl = (20 + len(options)) // 4
    hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + len(payload), 1, frag_offset,
                      64, proto, 0, ipaddress.IPv4Address(src).packed,
                      ipaddress.IPv4Address(dst).packed)
    return hdr + options + payload


def ipv6(src: str, dst: str, next_header: int, payload: bytes, hop_by_hop: bool = False) -> bytes:
    if hop_by_hop:  # 8-byte HBH header with PadN, then the real payload
        payload = struct.pack("!BB", next_header, 0) + b"\x01\x04\x00\x00\x00\x00" + payload
        next_header = 0
    return struct.pack("!IHBB16s16s", 0x60000000, len(payload), next_header, 64,
                       ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed) \
        + payload


# --- L2 ------------------------------------------------------------------------------------

def ether(payload: bytes, ethertype: int = 0x0800, vlan: int | None = None) -> bytes:
    hdr = b"\x02" * 6 + b"\x04" * 6
    if vlan is not None:
        hdr += struct.pack("!HH", 0x8100, vlan)
    return hdr + struct.pack("!H", ethertype) + payload


def null_lo(payload: bytes, af: int = 2) -> bytes:
    return struct.pack("<I", af) + payload


def sll(payload: bytes, proto: int = 0x0800) -> bytes:
    return struct.pack("!HHH8sH", 4, 1, 6, b"\x00" * 8, proto) + payload


def sll2(payload: bytes, proto: int = 0x0800) -> bytes:
    return struct.pack("!HHIHBB8s", proto, 0, 2, 1, 4, 6, b"\x00" * 8) + payload


def pktap(inner: bytes, dlt: int, pid: int, comm: str, epid: int = -1, ecomm: str = "",
          endian: str = "<") -> bytes:
    """struct pktap_header, 156 bytes, as xnu lays it out."""
    hdr = bytearray(156)
    struct.pack_into(endian + "III", hdr, 0, 156, 1, dlt)
    hdr[12:12 + 3] = b"en0"
    struct.pack_into(endian + "i", hdr, 52, pid)
    hdr[56:56 + len(comm)] = comm.encode()
    struct.pack_into(endian + "i", hdr, 84, epid)
    hdr[88:88 + len(ecomm)] = ecomm.encode()
    return bytes(hdr) + inner


# --- L7 ------------------------------------------------------------------------------------

def _qname(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def dns_query(name: str, qtype: int = 1, msg_id: int = 0x1234) -> bytes:
    return struct.pack("!6H", msg_id, 0x0100, 1, 0, 0, 0) + _qname(name) + struct.pack("!HH",
                                                                                        qtype, 1)


def dns_response(name: str, ips: list[str], cname: str | None = None,
                 msg_id: int = 0x1234, qtype: int = 1) -> bytes:
    """Answers use 0xC00C pointers back to the question name, like real resolvers."""
    answers = []
    owner = b"\xc0\x0c"
    if cname:
        target = _qname(cname)
        answers.append(owner + struct.pack("!HHIH", 5, 1, 60, len(target)) + target)
        owner = struct.pack("!H", 0xC000 | (12 + len(_qname(name)) + 4 + 12))  # -> cname rdata
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        rtype = 1 if addr.version == 4 else 28
        answers.append(owner + struct.pack("!HHIH", rtype, 1, 60, len(addr.packed)) + addr.packed)
    hdr = struct.pack("!6H", msg_id, 0x8180, 1, len(answers), 0, 0)
    return hdr + _qname(name) + struct.pack("!HH", qtype, 1) + b"".join(answers)


def _ext(etype: int, body: bytes) -> bytes:
    return struct.pack("!HH", etype, len(body)) + body


def tls_client_hello(sni: str | None, alpn: tuple[str, ...] = ("h2", "http/1.1"),
                     tls13: bool = True, padding: int = 0,
                     record_split: int | None = None) -> bytes:
    exts = b""
    if sni is not None:
        name = sni.encode()
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
    if alpn:
        protos = b"".join(bytes([len(p)]) + p.encode() for p in alpn)
        exts += _ext(0x0010, struct.pack("!H", len(protos)) + protos)
    if tls13:
        exts += _ext(0x002B, b"\x04\x03\x04\x03\x03")
    if padding:
        exts += _ext(0x0015, b"\x00" * padding)
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32
            + struct.pack("!H", 4) + b"\x13\x01\x13\x02" + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3) + body
    chunks = [hs] if record_split is None else [hs[:record_split], hs[record_split:]]
    return b"".join(b"\x16\x03\x01" + struct.pack("!H", len(c)) + c for c in chunks)


def http_get(host: str, path: str = "/") -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: t\r\n\r\n".encode()


# --- capture files -------------------------------------------------------------------------

def pcap(frames: list[tuple[float, bytes]], linktype: int = 1, endian: str = "<",
         nanos: bool = False) -> bytes:
    magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
    out = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    scale = 1_000_000_000 if nanos else 1_000_000
    for ts, data in frames:
        sec = int(ts)
        frac = round((ts - sec) * scale)
        out += struct.pack(endian + "IIII", sec, frac, len(data), len(data)) + data
    return out


def _pad4(b: bytes) -> bytes:
    return b + b"\x00" * (-len(b) % 4)


def _opt(code: int, value: bytes, endian: str) -> bytes:
    return struct.pack(endian + "HH", code, len(value)) + _pad4(value)


def _block(btype: int, body: bytes, endian: str) -> bytes:
    total = 12 + len(body)
    return struct.pack(endian + "II", btype, total) + body + struct.pack(endian + "I", total)


def pcapng(frames: list[tuple[float, bytes, int | None, int | None]], linktype: int = 1,
           procs: list[tuple[int, str]] = (), endian: str = "<", tsresol: int | None = None,
           extra_blocks: bytes = b"") -> bytes:
    """frames: (ts, data, pib_index, effective_pib_index). Uses Apple PIB 0x80000001."""
    shb = _block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1), endian)
    idb_opts = b""
    if tsresol is not None:
        idb_opts = _opt(9, bytes([tsresol]), endian) + struct.pack(endian + "HH", 0, 0)
    out = shb + _block(1, struct.pack(endian + "HHI", linktype, 0, 65535) + idb_opts, endian)
    for pid, name in procs:
        body = struct.pack(endian + "I", pid) + _opt(2, name.encode(), endian) \
            + struct.pack(endian + "HH", 0, 0)
        out += _block(0x80000001, body, endian)
    out += extra_blocks
    units = 10 ** (tsresol or 6)
    for ts, data, pib, epib in frames:
        t = round(ts * units)
        opts = b""
        if pib is not None:
            opts += _opt(0x8001, struct.pack(endian + "I", pib), endian)
        if epib is not None:
            opts += _opt(0x8003, struct.pack(endian + "I", epib), endian)
        if opts:
            opts += struct.pack(endian + "HH", 0, 0)
        body = struct.pack(endian + "IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(data), len(data)) \
            + _pad4(data) + opts
        out += _block(6, body, endian)
    return out


# --- canned conversations ------------------------------------------------------------------

LOCAL = "192.168.1.20"
RESOLVER = "192.168.1.1"
EXAMPLE_IP = "93.184.215.14"


def curl_example_frames(t0: float = 1000.0) -> list[tuple[float, bytes]]:
    """DNS lookup of example.com, then TCP + TLS ClientHello with SNI example.com (Ethernet)."""
    return [
        (t0, ether(ipv4(LOCAL, RESOLVER, 17, udp(53001, 53, dns_query("example.com"))))),
        (t0 + 0.01, ether(ipv4(RESOLVER, LOCAL, 17,
                                udp(53, 53001, dns_response("example.com", [EXAMPLE_IP]))))),
        (t0 + 0.02, ether(ipv4(LOCAL, EXAMPLE_IP, 6, tcp(50500, 443, flags=SYN, seq=999)))),
        (t0 + 0.03, ether(ipv4(EXAMPLE_IP, LOCAL, 6, tcp(443, 50500, flags=SYN | ACK)))),
        (t0 + 0.04, ether(ipv4(LOCAL, EXAMPLE_IP, 6,
                                tcp(50500, 443, tls_client_hello("example.com"), seq=1000)))),
    ]


def loopback_frames(t0: float = 2000.0) -> list[tuple[float, bytes]]:
    return [
        (t0, ether(ipv4("127.0.0.1", "127.0.0.1", 6, tcp(51000, 8080, flags=SYN)))),
        (t0 + 0.01, ether(ipv4("127.0.0.1", "127.0.0.1", 6,
                                tcp(51000, 8080, http_get("localhost:8080"))))),
    ]
