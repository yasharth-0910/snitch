import json

import pytest

from snitch.cli import main
from snitch.parsers.link import DLT_EN10MB, DLT_PKTAP
from tests.fixtures import builders as b


@pytest.fixture
def leak_pcap(tmp_path):
    path = tmp_path / "leak.pcap"
    path.write_bytes(b.pcap(b.curl_example_frames() + b.loopback_frames()))
    return path


@pytest.fixture
def clean_pcap(tmp_path):
    path = tmp_path / "clean.pcap"
    path.write_bytes(b.pcap(b.loopback_frames()))
    return path


def test_clean_exit_0(clean_pcap, capsys):
    assert main(["inspect", str(clean_pcap)]) == 0
    assert "CLEAN" in capsys.readouterr().out


def test_leak_exit_1_with_json(leak_pcap, tmp_path, capsys):
    out = tmp_path / "report.json"
    assert main(["inspect", str(leak_pcap), "--json", str(out)]) == 1
    text = capsys.readouterr().out
    assert "LEAK DETECTED" in text and "example.com" in text

    report = json.loads(out.read_text())
    assert report["verdict"] == "LEAK_DETECTED" and report["exit_code"] == 1
    assert report["command"] == "inspect" and report["schema_version"] == 1
    assert report["summary"] == {"packets": 7, "flows": 3, "violations": 2}
    by_port = {f["dst_port"]: f for f in report["flows"]}
    assert by_port[53]["dns_queries"] == ["example.com"]
    assert by_port[443]["sni"] == "example.com" and by_port[443]["verdict"] == "violation"
    assert by_port[8080]["verdict"] == "allowed" and by_port[8080]["scope"] == "loopback"
    assert report["policy"]["allow_hosts"] == []


def test_allow_host_makes_it_clean(leak_pcap):
    assert main(["inspect", str(leak_pcap), "--allow-host", "example.com"]) == 0


def test_no_loopback_flags_localhost(clean_pcap):
    assert main(["inspect", str(clean_pcap), "--no-loopback"]) == 1


def test_policy_file(leak_pcap, tmp_path):
    pol = tmp_path / "p.toml"
    pol.write_text('[policy]\nallow_hosts = ["*.com"]\n')
    assert main(["inspect", str(leak_pcap), "--policy", str(pol)]) == 0


def test_dual_stack_lookups_are_distinct(tmp_path, capsys, monkeypatch):
    host = "www.wikipedia.org"

    def lookup(sport, qtype, ip, ts):
        q = b.dns_query(host, qtype=qtype, msg_id=sport)
        r = b.dns_response(host, [ip], msg_id=sport, qtype=qtype)
        return [(ts, b.ether(b.ipv4(b.LOCAL, b.RESOLVER, 17, b.udp(sport, 53, q)))),
                (ts + 0.01, b.ether(b.ipv4(b.RESOLVER, b.LOCAL, 17, b.udp(53, sport, r))))]

    path = tmp_path / "dual.pcap"
    path.write_bytes(b.pcap(lookup(60001, 1, "185.15.59.224", 1.0)
                            + lookup(60002, 28, "2a02:ec80:300:ed1a::1", 1.1)))
    out = tmp_path / "r.json"
    monkeypatch.setenv("COLUMNS", "200")
    assert main(["inspect", str(path), "--json", str(out)]) == 1
    text = capsys.readouterr().out
    assert f"dns? A {host}" in text and f"dns? AAAA {host}" in text
    lookups = [f["dns_lookups"] for f in json.loads(out.read_text())["flows"]]
    assert lookups == [[{"type": "A", "name": host}], [{"type": "AAAA", "name": host}]]


def test_pcapng_pktap_attribution(tmp_path):
    frames = [(ts, b.pktap(data, DLT_EN10MB, 4242, "curl"), None, None)
              for ts, data in b.curl_example_frames()]
    path = tmp_path / "pktap.pcapng"
    path.write_bytes(b.pcapng(frames, linktype=DLT_PKTAP))
    out = tmp_path / "r.json"
    assert main(["inspect", str(path), "--json", str(out)]) == 1
    flows = json.loads(out.read_text())["flows"]
    assert all(f["pids"] == [4242] and f["processes"] == ["curl"] for f in flows)


@pytest.mark.parametrize("make_args", [
    lambda d: ["inspect", str(d / "missing.pcap")],
    lambda d: ["inspect", str(d / "garbage.pcap")],
    lambda d: ["inspect", str(d / "clean.pcap"), "--policy", str(d / "bad.toml")],
    lambda d: ["inspect", str(d / "clean.pcap"), "--allow-cidr", "not-a-cidr"],
    lambda d: ["inspect", str(d / "clean.pcap"), "--json", str(d / "no-dir" / "r.json")],
    lambda d: ["run", "--", "true"],
    lambda d: ["attach", "--pid", "1"],
])
def test_errors_exit_2(tmp_path, clean_pcap, make_args, capsys):
    (tmp_path / "garbage.pcap").write_bytes(b"hello world")
    (tmp_path / "bad.toml").write_text("[policy\n")
    assert main(make_args(tmp_path)) == 2
    assert "snitch: error:" in capsys.readouterr().err


def test_usage_error_exit_2():
    with pytest.raises(SystemExit) as e:
        main(["inspect"])
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        main(["inspect", "x.pcap", "--no-loopback", "--allow-loopback"])
    assert e.value.code == 2
