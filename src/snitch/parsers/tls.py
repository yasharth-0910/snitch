"""TLS ClientHello decoding: SNI, ALPN and negotiated-version hint."""

from __future__ import annotations

import struct

from snitch.models import TLSClientHello

EXT_SNI, EXT_ALPN, EXT_SUPPORTED_VERSIONS = 0x0000, 0x0010, 0x002B
_VERSIONS = {0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}
_MAX_HANDSHAKE = 65536


def parse_client_hello(data: bytes) -> TLSClientHello | None:
    """Parse a ClientHello at the start of a client->server byte stream.

    The hello may span several TLS records (big post-quantum key shares do); records are
    joined first. If the bytes run out mid-extensions, whatever was decoded is returned.
    """
    buf = bytes(data)
    if len(buf) < 9 or buf[0] != 0x16 or buf[1] != 0x03:
        return None

    hs = bytearray()
    off = 0
    while off + 5 <= len(buf) and buf[off] == 0x16 and len(hs) < _MAX_HANDSHAKE:
        rlen = struct.unpack_from("!H", buf, off + 3)[0]
        hs += buf[off + 5 : off + 5 + rlen]
        off += 5 + rlen
    if len(hs) < 6 or hs[0] != 0x01:
        return None
    body = bytes(hs[4 : 4 + int.from_bytes(hs[1:4])])
    if len(body) < 2:
        return None

    version = struct.unpack_from("!H", body)[0]
    sni: str | None = None
    alpn: list[str] = []
    try:
        p = 2 + 32
        p += 1 + body[p]  # session id
        p += 2 + struct.unpack_from("!H", body, p)[0]  # cipher suites
        p += 1 + body[p]  # compression methods
        ext_end = min(p + 2 + struct.unpack_from("!H", body, p)[0], len(body))
        p += 2
        while p + 4 <= ext_end:
            etype, elen = struct.unpack_from("!HH", body, p)
            ext = body[p + 4 : p + 4 + elen]
            p += 4 + elen
            if etype == EXT_SNI:
                sni = _sni(ext) or sni
            elif etype == EXT_ALPN:
                alpn = _alpn(ext)
            elif etype == EXT_SUPPORTED_VERSIONS and ext:
                offered = {struct.unpack_from("!H", ext, i)[0] for i in range(1, ext[0], 2)}
                if 0x0304 in offered:
                    version = 0x0304
    except (struct.error, IndexError):
        pass  # truncated: keep what we have
    return TLSClientHello(_VERSIONS.get(version, f"0x{version:04x}"), sni, tuple(alpn))


def _sni(ext: bytes) -> str | None:
    try:
        end = min(2 + struct.unpack_from("!H", ext)[0], len(ext))
        p = 2
        while p + 3 <= end:
            name_type, nlen = ext[p], struct.unpack_from("!H", ext, p + 1)[0]
            if name_type == 0 and p + 3 + nlen <= len(ext):
                name = ext[p + 3 : p + 3 + nlen].decode("ascii", "replace")
                return name.lower().rstrip(".") or None
            p += 3 + nlen
    except (struct.error, IndexError):
        pass
    return None


def _alpn(ext: bytes) -> list[str]:
    out: list[str] = []
    try:
        end = min(2 + struct.unpack_from("!H", ext)[0], len(ext))
        p = 2
        while p < end:
            n = ext[p]
            if p + 1 + n > len(ext):
                break
            out.append(ext[p + 1 : p + 1 + n].decode("ascii", "replace"))
            p += 1 + n
    except (struct.error, IndexError):
        pass
    return out
