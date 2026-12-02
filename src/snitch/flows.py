"""Decode raw packets and fold them into per-conversation FlowEvents."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable

from snitch.models import FlowEvent, RawPacket, TransportSegment
from snitch.parsers.dns import TYPE_A, TYPE_AAAA, parse_dns, qtype_name
from snitch.parsers.http import parse_http_request
from snitch.parsers.ip import classify, parse_ip
from snitch.parsers.link import parse_link
from snitch.parsers.tls import parse_client_hello
from snitch.parsers.transport import ACK, SYN, parse_tcp, parse_udp

DNS_PORTS = frozenset({53, 5353})
STREAM_LIMIT = 16384  # client->server bytes kept per TCP flow for TLS/HTTP sniffing
_PROTO_NAMES = {1: "icmp", 58: "icmp6"}

FlowKey = tuple[str, str, int, str, int]  # proto, client, cport, server, sport


def _src_is_client(seg: TransportSegment) -> bool:
    if seg.proto == "tcp" and seg.flags & SYN:
        return not seg.flags & ACK
    if seg.dst_port in DNS_PORTS:
        return True
    if seg.src_port in DNS_PORTS:
        return False
    # ponytail: lower port = server. Fine for egress; wrong for two high ports mid-stream.
    return seg.dst_port <= seg.src_port


def _host_only(host: str) -> str:
    if host.startswith("["):
        host = host[1 : host.find("]")] if "]" in host else host[1:]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.rstrip(".")


def _reassemble(segs: dict[int, bytes]) -> bytes:
    # ponytail: ignores 32-bit seq wraparound inside the first 16KB of a connection.
    out = bytearray()
    pos: int | None = None
    for seq in sorted(segs):
        if pos is None:
            pos = seq
        if seq > pos:
            break  # gap, missing segment
        payload = segs[seq]
        out += payload[pos - seq :]
        pos = max(pos, seq + len(payload))
        if len(out) >= STREAM_LIMIT:
            break
    return bytes(out[:STREAM_LIMIT])


def build_flows(packets: Iterable[RawPacket]) -> tuple[list[FlowEvent], int]:
    """Returns (flows sorted by first packet, total packets read)."""
    flows: dict[FlowKey, FlowEvent] = {}
    streams: dict[FlowKey, dict[int, bytes]] = {}
    # Passive DNS cache: answers from *every* DNS packet in the capture, whoever it belongs to.
    # On macOS that includes mDNSResponder's replies, so target flows still correlate.
    answers: dict[str, set[str]] = defaultdict(set)  # ip -> names that resolved to it
    count = 0

    for raw in packets:
        count += 1
        frame = parse_link(raw.linktype, raw.data)
        ip = parse_ip(frame.payload) if frame else None
        if frame is None or ip is None or ip.fragment:
            continue

        seg = parse_tcp(ip.payload) if ip.proto == 6 else None
        if ip.proto == 17:
            seg = parse_udp(ip.payload)
        if seg is not None:
            proto, sport, dport = seg.proto, seg.src_port, seg.dst_port
        else:
            proto, sport, dport = _PROTO_NAMES.get(ip.proto, f"ip{ip.proto}"), 0, 0

        fwd: FlowKey = (proto, ip.src, sport, ip.dst, dport)
        rev: FlowKey = (proto, ip.dst, dport, ip.src, sport)
        if fwd in flows:
            key, outbound = fwd, True
        elif rev in flows:
            key, outbound = rev, False
        else:
            outbound = seg is None or _src_is_client(seg)
            key = fwd if outbound else rev

        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = FlowEvent(*key, scope=classify(key[3]), first_ts=raw.ts,
                                          last_ts=raw.ts)
        flow.packets += 1
        flow.byte_count += len(raw.data)
        flow.first_ts = min(flow.first_ts, raw.ts)
        flow.last_ts = max(flow.last_ts, raw.ts)
        pid = frame.pid if frame.pid is not None else raw.pid
        comm = frame.comm or raw.comm
        if pid is not None:
            flow.pids.add(pid)
        if comm:
            flow.comms.add(comm)
        epid = frame.epid if frame.epid is not None else raw.epid
        ecomm = frame.ecomm or raw.ecomm
        if epid is not None:
            flow.epids.add(epid)
        if ecomm:
            flow.ecomms.add(ecomm)

        if seg is None or not seg.payload:
            continue
        if sport in DNS_PORTS or dport in DNS_PORTS:
            msg = parse_dns(seg.payload[2:] if proto == "tcp" else seg.payload)
            if msg is not None:
                names = [q.name for q in msg.questions]
                flow.dns_queries.extend(n for n in names if n not in flow.dns_queries)
                for q in msg.questions:
                    if (lookup := (qtype_name(q.qtype), q.name)) not in flow.dns_lookups:
                        flow.dns_lookups.append(lookup)
                for ans in msg.answers:
                    if ans.rtype in (TYPE_A, TYPE_AAAA):
                        answers[ans.value].update(names)
                        answers[ans.value].add(ans.name)
                continue
        if proto == "tcp" and outbound:
            segs = streams.setdefault(key, {})
            if sum(map(len, segs.values())) < STREAM_LIMIT:
                segs.setdefault(seg.seq, seg.payload)

    for key, segs in streams.items():
        data, flow = _reassemble(segs), flows[key]
        if (hello := parse_client_hello(data)) is not None:
            flow.sni, flow.alpn, flow.tls_version = hello.sni, hello.alpn, hello.version
        elif (req := parse_http_request(data)) is not None:
            flow.http_method = req.method
            flow.http_host = _host_only(req.host) if req.host else None

    for flow in flows.values():
        flow.dns_names = sorted(answers.get(flow.dst, ()))
        # A TLS/HTTP hostname also counts: mDNSResponder answers repeat lookups from its cache
        # without touching the wire, and that must not look like raw-IP egress.
        flow.resolved = bool(flow.dns_names) or any(
            _is_hostname(n) for n in (flow.sni, flow.http_host) if n
        )
    return sorted(flows.values(), key=lambda f: f.first_ts), count


def _is_hostname(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return True
    return False


def select_flows(flows: Iterable[FlowEvent], pids: set[int]) -> list[FlowEvent]:
    """Flows where any packet's pid OR effective pid is in `pids`.

    Working per flow, not per packet, keeps the packets the kernel could not attribute
    (mDNSResponder's outbound queries carry no pid/epid at all, only its replies do).
    """
    return [f for f in flows if (f.pids | f.epids) & pids]
