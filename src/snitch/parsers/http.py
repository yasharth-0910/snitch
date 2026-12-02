"""Plaintext HTTP/1.x request line + Host header."""

from __future__ import annotations

from snitch.models import HTTPRequestMeta

METHODS = {b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH", b"CONNECT"}
_MAX_SCAN = 8192


def parse_http_request(data: bytes) -> HTTPRequestMeta | None:
    buf = bytes(data[:_MAX_SCAN])
    head, _, rest = buf.partition(b"\r\n")
    parts = head.split(b" ")
    if len(parts) != 3 or parts[0] not in METHODS or not parts[2].startswith(b"HTTP/"):
        return None
    host = None
    for line in rest.split(b"\r\n"):
        if not line:
            break
        name, sep, value = line.partition(b":")
        if sep and name.strip().lower() == b"host":
            host = value.strip().decode("latin-1").lower() or None
            break
    return HTTPRequestMeta(parts[0].decode(), parts[1].decode("latin-1"), host)
