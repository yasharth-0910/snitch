import pytest

from snitch.flows import build_flows
from snitch.models import FlowEvent, Policy, RawPacket
from snitch.parsers.ip import classify
from snitch.policy import (
    DOH_DOT_EVASION,
    PLAINTEXT_HTTP,
    RAW_IP_NO_DNS,
    PolicyError,
    build_policy,
    evaluate,
    host_allowed,
)
from tests.fixtures import builders as b


def flow(dst, port=443, proto="tcp", **kw) -> FlowEvent:
    return FlowEvent(proto, "192.168.1.20", 50000, dst, port, classify(dst), 0.0, 0.0, **kw)


def verdict(f: FlowEvent, policy: Policy | None = None) -> str | None:
    v = evaluate([f], policy or Policy())
    return v[0].reason if v else None


# --- loading -------------------------------------------------------------------------------

def test_defaults():
    p = build_policy()
    assert p == Policy() and p.allow_loopback and not p.allow_private_lan


def test_toml_and_cli_merge(tmp_path):
    path = tmp_path / "snitch.toml"
    path.write_text(
        '[policy]\nallow_private_lan = true\nallow_hosts = ["*.HuggingFace.co."]\n'
        'allow_cidrs = ["10.0.0.0/8"]\nallow_ports = [443]\n'
    )
    p = build_policy(path, allow_hosts=["api.github.com"], allow_cidrs=["192.168.1.5"],
                     allow_loopback=False)
    assert p.allow_private_lan and not p.allow_loopback
    assert p.allow_hosts == ("*.huggingface.co", "api.github.com")
    assert p.allow_cidrs == ("10.0.0.0/8", "192.168.1.5/32")
    assert p.allow_ports == (443,)


@pytest.mark.parametrize("toml", [
    "[policy\n",                                   # bad TOML
    "[policy]\nallow_loopbak = true\n",            # typo key
    "[policy]\nallow_loopback = 1\n",              # wrong type
    '[policy]\nallow_cidrs = ["10.0.0.0/33"]\n',   # bad CIDR
    '[policy]\nallow_hosts = ["api.*.com"]\n',     # mid wildcard
    "[policy]\nallow_ports = [70000]\n",           # bad port
    '[policy]\nallow_hosts = "x.com"\n',           # not a list
])
def test_invalid_policy(tmp_path, toml):
    path = tmp_path / "bad.toml"
    path.write_text(toml)
    with pytest.raises(PolicyError):
        build_policy(path)


def test_missing_policy_file(tmp_path):
    with pytest.raises(PolicyError):
        build_policy(tmp_path / "nope.toml")


def test_host_matching():
    pats = ("api.github.com", "*.huggingface.co")
    assert host_allowed("API.github.com.", pats)
    assert host_allowed("cdn-lfs.huggingface.co", pats)
    assert not host_allowed("huggingface.co", pats)  # wildcard means subdomains only
    assert not host_allowed("evilhuggingface.co", pats)
    assert not host_allowed("github.com", pats)


# --- evaluation ----------------------------------------------------------------------------

def test_loopback_toggle():
    assert verdict(flow("127.0.0.1", 11434)) is None
    assert "loopback" in verdict(flow("::1", 11434), Policy(allow_loopback=False))


def test_public_sni_allowlist_and_wildcard():
    f = flow("93.184.215.14", sni="example.com", resolved=True)
    assert verdict(f) == "non-allowlisted public destination"
    assert verdict(f, Policy(allow_hosts=("example.com",))) is None
    g = flow("18.1.1.1", sni="cdn-lfs.huggingface.co", resolved=True)
    assert verdict(g, Policy(allow_hosts=("*.huggingface.co",))) is None


def test_sni_must_match_even_if_dns_name_does():
    f = flow("93.184.215.14", sni="evil.com", dns_names=["example.com"], resolved=True)
    assert verdict(f, Policy(allow_hosts=("example.com",))) is not None
    g = flow("93.184.215.14", dns_names=["example.com"], resolved=True)  # no SNI (e.g. QUIC)
    assert verdict(g, Policy(allow_hosts=("example.com",))) is None


def test_cidr_and_ports():
    f = flow("140.82.112.3", 22)
    assert verdict(f, Policy(allow_cidrs=("140.82.112.0/20",))) is None
    assert verdict(f, Policy(allow_cidrs=("140.82.112.0/20",), allow_ports=(443,))) is not None
    assert verdict(flow("2001:db8::1"), Policy(allow_cidrs=("10.0.0.0/8",))) is not None


def test_private_lan():
    f = flow("192.168.1.50", 8080)
    assert "private" in verdict(f)
    assert verdict(f, Policy(allow_private_lan=True)) is None
    assert "multicast" in verdict(flow("224.0.0.251", 5353, "udp"))


def test_dns_lookup_rules():
    f = flow("192.168.1.1", 53, "udp", dns_queries=["telemetry.vendor.io"])
    assert verdict(f) == "DNS lookup of telemetry.vendor.io"
    assert verdict(f, Policy(allow_hosts=("*.vendor.io",))) is None
    # With fail_on_dns_only off, the resolver's own address decides.
    assert verdict(f, Policy(fail_on_dns_only=False, allow_private_lan=True)) is None
    assert verdict(f, Policy(fail_on_dns_only=False)) is not None


def test_doh_and_raw_ip_flags():
    f = flow("1.1.1.1", 443, sni="cloudflare-dns.com")
    assert verdict(f, Policy(allow_hosts=("cloudflare-dns.com",))) is not None  # no rescue
    assert DOH_DOT_EVASION in f.flags and RAW_IP_NO_DNS in f.flags
    assert verdict(f, Policy(allow_cidrs=("1.1.1.1/32",))) is None  # explicit CIDR wins
    dot = flow("2606:4700:4700::1111", 853)
    evaluate([dot], Policy())
    assert DOH_DOT_EVASION in dot.flags
    quiet = flow("1.1.1.1", 443)
    evaluate([quiet], Policy(flag_doh_evasion=False, flag_raw_ip_without_dns=False))
    assert quiet.flags == ()


def test_resolved_flow_is_not_raw_ip():
    f = flow("93.184.215.14", resolved=True, dns_names=["example.com"])
    evaluate([f], Policy())
    assert RAW_IP_NO_DNS not in f.flags


def test_plaintext_http_flag():
    f = flow("93.184.215.14", 80, http_method="GET", http_host="example.com", resolved=True)
    evaluate([f], Policy(allow_hosts=("example.com",)))
    assert f.flags == (PLAINTEXT_HTTP,)
    lo = flow("127.0.0.1", 8080, http_method="GET", http_host="localhost")
    evaluate([lo], Policy())
    assert lo.flags == ()


# --- end to end through the flow builder ---------------------------------------------------

def _raw(frames):
    return [RawPacket(ts, 1, data) for ts, data in frames]


def test_curl_like_capture():
    flows, count = build_flows(_raw(b.curl_example_frames()))
    assert count == 5 and len(flows) == 2
    dns, tls = flows
    assert dns.dns_queries == ["example.com"] and dns.dst_port == 53
    assert (tls.dst, tls.dst_port, tls.sni, tls.tls_version) == (
        b.EXAMPLE_IP, 443, "example.com", "TLS1.3")
    assert tls.dns_names == ["example.com"] and tls.resolved and tls.packets == 3
    violations = evaluate(flows, Policy())
    assert len(violations) == 2 and RAW_IP_NO_DNS not in tls.flags
    assert evaluate(flows, Policy(allow_hosts=("example.com",))) == []


def test_tls_hello_reassembled_from_two_tcp_segments():
    hello = b.tls_client_hello("big.example.net", padding=1800)
    seg1, seg2 = hello[:1400], hello[1400:]
    frames = [
        (1.0, b.ether(b.ipv4(b.LOCAL, "34.1.1.1", 6, b.tcp(50001, 443, seg2, seq=2400)))),
        (1.1, b.ether(b.ipv4(b.LOCAL, "34.1.1.1", 6, b.tcp(50001, 443, seg1, seq=1000)))),
        (1.2, b.ether(b.ipv4(b.LOCAL, "34.1.1.1", 6, b.tcp(50001, 443, seg1, seq=1000)))),  # rexmit
    ]
    (f,) = build_flows(_raw(frames))[0]
    assert f.sni == "big.example.net"


def test_raw_ip_doh_capture():
    frames = [(1.0, b.ether(b.ipv4(b.LOCAL, "1.1.1.1", 6, b.tcp(50002, 443, flags=b.SYN))))]
    flows, _ = build_flows(_raw(frames))
    (v,) = evaluate(flows, Policy())
    assert set(v.flow.flags) == {RAW_IP_NO_DNS, DOH_DOT_EVASION}
