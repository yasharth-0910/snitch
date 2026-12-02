import random

import pytest

from snitch.parsers.dns import parse_dns, qtype_name, read_name
from snitch.parsers.http import parse_http_request
from snitch.parsers.ip import classify, parse_ip
from snitch.parsers.link import (
    DLT_EN10MB,
    DLT_LINUX_SLL,
    DLT_LINUX_SLL2,
    DLT_LOOP,
    DLT_NULL,
    DLT_PKTAP,
    DLT_RAW,
    LINKTYPE_PKTAP,
    parse_link,
)
from snitch.parsers.tls import parse_client_hello
from snitch.parsers.transport import SYN, parse_tcp, parse_udp
from tests.fixtures import builders as b

V4_TCP = b.ipv4("10.0.0.2", "93.184.215.14", 6, b.tcp(50000, 443, b"hi"))
V6_UDP = b.ipv6("fe80::1", "2001:4860:4860::8888", 17, b.udp(50001, 53, b.dns_query("x.org")))


# --- link -----------------------------------------------------------------------------------

def test_ethernet_ipv4():
    f = parse_link(DLT_EN10MB, b.ether(V4_TCP))
    assert f.ethertype == 0x0800 and f.payload == V4_TCP and f.pid is None


def test_ethernet_vlan():
    f = parse_link(DLT_EN10MB, b.ether(V6_UDP, ethertype=0x86DD, vlan=42))
    assert f.ethertype == 0x86DD and f.payload == V6_UDP


def test_null_loopback_ipv4_and_ipv6():
    assert parse_link(DLT_NULL, b.null_lo(V4_TCP, af=2)).ethertype == 0x0800
    assert parse_link(DLT_NULL, b.null_lo(V6_UDP, af=30)).ethertype == 0x86DD
    assert parse_link(DLT_LOOP, (2).to_bytes(4, "big") + V4_TCP).payload == V4_TCP
    assert parse_link(DLT_NULL, b.null_lo(V4_TCP, af=99)) is None


def test_raw_sll_sll2():
    assert parse_link(DLT_RAW, V4_TCP).payload == V4_TCP
    assert parse_link(101, V6_UDP).ethertype == 0x86DD
    assert parse_link(DLT_LINUX_SLL, b.sll(V4_TCP)).payload == V4_TCP
    assert parse_link(DLT_LINUX_SLL2, b.sll2(V6_UDP, proto=0x86DD)).payload == V6_UDP
    assert parse_link(DLT_LINUX_SLL, b.sll(V4_TCP, proto=0x0806)) is None  # ARP


@pytest.mark.parametrize("linktype", [DLT_PKTAP, LINKTYPE_PKTAP])
@pytest.mark.parametrize("endian", ["<", ">"])
def test_pktap_carries_pid_and_comm(linktype, endian):
    frame = b.pktap(b.ether(V4_TCP), DLT_EN10MB, 4242, "curl", epid=77, ecomm="python3",
                    endian=endian)
    f = parse_link(linktype, frame)
    assert (f.pid, f.comm, f.epid, f.ecomm) == (4242, "curl", 77, "python3")
    assert f.payload == V4_TCP


def test_pktap_over_null_loopback():
    f = parse_link(DLT_PKTAP, b.pktap(b.null_lo(V4_TCP), DLT_NULL, 1, "ollama"))
    assert f.comm == "ollama" and f.payload == V4_TCP


def test_pktap_bad_header_length():
    frame = bytearray(b.pktap(b.ether(V4_TCP), DLT_EN10MB, 1, "x"))
    frame[0:4] = (10_000).to_bytes(4, "little")
    assert parse_link(DLT_PKTAP, bytes(frame)) is None
    assert parse_link(DLT_PKTAP, b.pktap(b"", DLT_PKTAP, 1, "x")) is None  # no nesting


# --- ip / transport ------------------------------------------------------------------------

def test_ipv4_with_options():
    pkt = parse_ip(b.ipv4("10.0.0.2", "8.8.8.8", 17, b.udp(1, 2, b"x"), options=b"\x01" * 4))
    assert (pkt.version, pkt.src, pkt.dst, pkt.proto) == (4, "10.0.0.2", "8.8.8.8", 17)
    assert parse_udp(pkt.payload).payload == b"x"


def test_ipv4_trims_ethernet_padding():
    pkt = parse_ip(b.ipv4("10.0.0.2", "8.8.8.8", 17, b.udp(1, 2, b"")) + b"\x00" * 18)
    assert len(pkt.payload) == 8


def test_ipv4_non_first_fragment():
    assert parse_ip(b.ipv4("10.0.0.2", "8.8.8.8", 17, b"junk", frag_offset=185)).fragment


def test_ipv6_with_hop_by_hop():
    pkt = parse_ip(b.ipv6("::1", "2606:4700:4700::1111", 6, b.tcp(1, 853), hop_by_hop=True))
    assert pkt.proto == 6 and pkt.dst == "2606:4700:4700::1111"
    assert parse_tcp(pkt.payload).dst_port == 853


@pytest.mark.parametrize("addr,scope", [
    ("127.0.0.1", "loopback"), ("::1", "loopback"), ("169.254.1.1", "link_local"),
    ("fe80::1", "link_local"), ("224.0.0.251", "multicast"), ("ff02::fb", "multicast"),
    ("192.168.1.1", "private"), ("10.1.2.3", "private"), ("fd00::1", "private"),
    ("100.64.0.1", "private"), ("8.8.8.8", "public"), ("2001:4860:4860::8888", "public"),
    ("::ffff:127.0.0.1", "loopback"),
])
def test_classify(addr, scope):
    assert classify(addr) == scope


def test_tcp_flags_options_payload():
    seg = parse_tcp(b.tcp(5555, 80, b"payload", flags=SYN, seq=7, options=b"\x01" * 12))
    assert (seg.src_port, seg.dst_port, seg.flags, seg.seq, seg.payload) == (
        5555, 80, SYN, 7, b"payload")


def test_tcp_bad_data_offset():
    raw = bytearray(b.tcp(1, 2))
    raw[12] = 0x10  # data offset 4 bytes < 20
    assert parse_tcp(bytes(raw)) is None


# --- dns ------------------------------------------------------------------------------------

def test_dns_query():
    msg = parse_dns(b.dns_query("API.Example.com", qtype=28))
    assert not msg.is_response
    assert [(q.name, q.qtype) for q in msg.questions] == [("api.example.com", 28)]


def test_dns_response_compression_cname_a_aaaa():
    msg = parse_dns(b.dns_response("www.example.com", ["93.184.215.14", "2606:2800::1"],
                                   cname="edge.cdn.net"))
    assert msg.is_response
    assert [(a.name, a.rtype, a.value) for a in msg.answers] == [
        ("www.example.com", 5, "edge.cdn.net"),
        ("edge.cdn.net", 1, "93.184.215.14"),
        ("edge.cdn.net", 28, "2606:2800::1"),
    ]


@pytest.mark.parametrize("qtype,name", [
    (1, "A"), (28, "AAAA"), (65, "HTTPS"), (5, "CNAME"), (16, "TXT"), (33, "SRV"),
    (64, "SVCB"), (99, "TYPE99"), (65280, "TYPE65280"),
])
def test_qtype_names(qtype, name):
    assert qtype_name(qtype) == name


def test_dns_cyclic_pointer_returns_none():
    # Question name is a pointer to itself (offset 12): must not loop or recurse.
    looped = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\xc0\x0c" + b"\x00\x01\x00\x01"
    assert parse_dns(looped) is None
    # Two pointers that bounce between each other.
    buf = b"\x00" * 12 + b"\xc0\x0e\xc0\x0c"
    assert read_name(buf, 12) is None


def test_dns_truncated_answers_are_partial():
    full = b.dns_response("example.com", ["93.184.215.14", "93.184.215.15"])
    msg = parse_dns(full[:-3])
    assert [a.value for a in msg.answers] == ["93.184.215.14"]


def test_dns_garbage():
    assert parse_dns(b"\x00" * 11) is None
    assert parse_dns(b"\x00" * 12) is None  # zero questions


# --- tls / http ----------------------------------------------------------------------------

def test_tls13_sni_alpn():
    hello = parse_client_hello(b.tls_client_hello("Example.COM"))
    assert (hello.version, hello.sni, hello.alpn) == ("TLS1.3", "example.com", ("h2", "http/1.1"))


def test_tls12_no_sni():
    hello = parse_client_hello(b.tls_client_hello(None, alpn=(), tls13=False))
    assert (hello.version, hello.sni, hello.alpn) == ("TLS1.2", None, ())


def test_tls_hello_split_across_records():
    data = b.tls_client_hello("split.example.org", padding=600, record_split=100)
    assert parse_client_hello(data).sni == "split.example.org"


def test_tls_truncated_keeps_early_sni():
    data = b.tls_client_hello("early.example.org", padding=2000)
    hello = parse_client_hello(data[:200])  # SNI is first, padding cut off
    assert hello.sni == "early.example.org"


def test_tls_not_a_handshake():
    assert parse_client_hello(b"GET / HTTP/1.1\r\n\r\n") is None
    assert parse_client_hello(b"\x17\x03\x03\x00\x05hello") is None


def test_http_host():
    req = parse_http_request(b.http_get("Example.com:8080", "/v1/x"))
    assert (req.method, req.path, req.host) == ("GET", "/v1/x", "example.com:8080")
    assert parse_http_request(b"SSH-2.0-OpenSSH_9.0\r\n") is None
    assert parse_http_request(b"GET / HTTP/1.1\r\n\r\n").host is None


# --- crash-proofing -------------------------------------------------------------------------

SAMPLES = [
    b.ether(V4_TCP), b.ether(V6_UDP, ethertype=0x86DD, vlan=7), b.sll2(V4_TCP),
    b.pktap(b.ether(V4_TCP), DLT_EN10MB, 1, "x"), b.dns_response("a.b.c", ["1.2.3.4"], "d.e"),
    b.tls_client_hello("fuzz.example", padding=50), b.http_get("h"),
]
PARSERS = [
    lambda d: [parse_link(lt, d) for lt in (0, 1, 12, 108, 113, 149, 258, 276)],
    parse_ip, parse_tcp, parse_udp, parse_dns, parse_client_hello, parse_http_request,
]


def test_every_prefix_and_random_mutation_is_safe():
    rng = random.Random(1234)
    for sample in SAMPLES:
        cases = [sample[:i] for i in range(len(sample) + 1)]
        for _ in range(200):
            m = bytearray(sample)
            for _ in range(rng.randint(1, 8)):
                m[rng.randrange(len(m))] = rng.randrange(256)
            cases.append(bytes(m))
        for data in cases:
            for parse in PARSERS:
                parse(data)  # must never raise
                parse(memoryview(data))
