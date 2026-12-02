"""Plain data types shared across the pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class RawPacket:
    """One captured frame plus whatever process metadata the capture format carried."""

    ts: float
    linktype: int
    data: bytes
    orig_len: int = 0
    pid: int | None = None
    comm: str | None = None
    epid: int | None = None
    ecomm: str | None = None


@dataclass(frozen=True, slots=True)
class LinkFrame:
    ethertype: int  # 0x0800 IPv4, 0x86DD IPv6
    payload: bytes
    pid: int | None = None
    comm: str | None = None
    epid: int | None = None
    ecomm: str | None = None


@dataclass(frozen=True, slots=True)
class IPPacket:
    version: int
    src: str
    dst: str
    proto: int
    payload: bytes
    fragment: bool = False  # True for non-first fragments (payload has no L4 header)


@dataclass(frozen=True, slots=True)
class TransportSegment:
    proto: str  # "tcp" | "udp"
    src_port: int
    dst_port: int
    payload: bytes
    flags: int = 0
    seq: int = 0


@dataclass(frozen=True, slots=True)
class DNSQuestion:
    name: str
    qtype: int


@dataclass(frozen=True, slots=True)
class DNSAnswer:
    name: str
    rtype: int
    value: str  # IP string for A/AAAA, target name for CNAME


@dataclass(frozen=True, slots=True)
class DNSMessage:
    id: int
    is_response: bool
    questions: tuple[DNSQuestion, ...]
    answers: tuple[DNSAnswer, ...]


@dataclass(frozen=True, slots=True)
class TLSClientHello:
    version: str
    sni: str | None
    alpn: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class HTTPRequestMeta:
    method: str
    path: str
    host: str | None


@dataclass(frozen=True, slots=True)
class Policy:
    allow_loopback: bool = True
    allow_private_lan: bool = False
    fail_on_dns_only: bool = True
    flag_doh_evasion: bool = True
    flag_raw_ip_without_dns: bool = True
    allow_hosts: tuple[str, ...] = ()
    allow_cidrs: tuple[str, ...] = ()
    allow_ports: tuple[int, ...] = ()


@dataclass(slots=True)
class FlowEvent:
    """One client->server conversation. `dst` is always the server side."""

    proto: str
    src: str
    src_port: int
    dst: str
    dst_port: int
    scope: str
    first_ts: float
    last_ts: float
    packets: int = 0
    byte_count: int = 0
    pids: set[int] = field(default_factory=set)
    comms: set[str] = field(default_factory=set)
    epids: set[int] = field(default_factory=set)  # macOS "effective" process (on whose behalf)
    ecomms: set[str] = field(default_factory=set)
    dns_queries: list[str] = field(default_factory=list)  # unique names, for policy
    dns_lookups: list[tuple[str, str]] = field(default_factory=list)  # unique (qtype, name)
    dns_names: list[str] = field(default_factory=list)  # names whose answers pointed at dst
    resolved: bool = False  # dst was reached via a name seen in DNS traffic
    sni: str | None = None
    alpn: tuple[str, ...] = ()
    tls_version: str | None = None
    http_method: str | None = None
    http_host: str | None = None
    flags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Violation:
    flow: FlowEvent
    reason: str


@dataclass(slots=True)
class AuditReport:
    command: str
    source: str
    policy: Policy
    packets: int
    flows: list[FlowEvent]
    violations: list[Violation]
    target_exit_code: int | None = None
    saved_pcap: str | None = None
    target_pids: list[int] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not self.violations

    @property
    def exit_code(self) -> int:
        return 0 if self.clean else 1
