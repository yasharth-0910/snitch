"""Offline tests for M2: privilege drop, PID/ePID filtering, mDNSResponder correlation,
tcpdump streaming + --save-pcap tee. No sudo needed."""

import io
import os
import pwd
import signal
import sys
import textwrap

import pytest

from snitch.capture.base import CaptureError
from snitch.capture.macos_pktap import PktapCapture
from snitch.capture.pcap_reader import read_packets
from snitch.cli import main
from snitch.flows import build_flows, select_flows
from snitch.models import Policy
from snitch.policy import RAW_IP_NO_DNS, evaluate
from snitch.process import (
    PidTree,
    drop_privileges_kwargs,
    run_target,
    sudo_user,
    supplementary_groups,
)
from tests.fixtures import builders as b

ME = pwd.getpwuid(os.getuid())
darwin_only = pytest.mark.skipif(sys.platform != "darwin", reason="libproc is macOS-only")


# --- privilege drop -------------------------------------------------------------------------

def test_no_drop_when_not_root():
    assert drop_privileges_kwargs({"SUDO_UID": "501", "SUDO_GID": "20"}, euid=501) == {}


def test_no_drop_for_real_root_shell():
    assert drop_privileges_kwargs({"HOME": "/var/root"}, euid=0) == {}
    assert sudo_user({"SUDO_UID": "abc", "SUDO_GID": "20"}, euid=0) is None


def test_drop_to_sudo_user_restores_identity():
    env = {"SUDO_UID": str(ME.pw_uid), "SUDO_GID": str(ME.pw_gid), "HOME": "/var/root",
           "USER": "root", "LOGNAME": "root", "PATH": "/usr/bin"}
    kw = drop_privileges_kwargs(env, euid=0)
    assert (kw["user"], kw["group"]) == (ME.pw_uid, ME.pw_gid)
    assert kw["env"]["HOME"] == ME.pw_dir
    assert kw["env"]["USER"] == kw["env"]["LOGNAME"] == ME.pw_name
    assert kw["env"]["PATH"] == "/usr/bin"
    assert ME.pw_gid in kw["extra_groups"]
    assert env["HOME"] == "/var/root"  # caller's mapping untouched


def test_extra_groups_capped_for_user_with_25_groups(monkeypatch):
    many = [g for g in range(100, 125)]  # 25 groups, primary gid buried in the middle
    monkeypatch.setattr(os, "getgrouplist", lambda name, gid: many + [many[3]])  # + a dupe
    monkeypatch.setattr(os, "sysconf", lambda key: 16)
    groups = supplementary_groups("admin", 112)
    assert len(groups) == 16 and groups[0] == 112 and len(set(groups)) == 16
    env = {"SUDO_UID": str(ME.pw_uid), "SUDO_GID": "112"}
    assert len(drop_privileges_kwargs(env, euid=0)["extra_groups"]) <= 16


@pytest.mark.parametrize("sysconf", [lambda key: -1, lambda key: (_ for _ in ()).throw(
    ValueError("unknown"))])
def test_extra_groups_fallbacks(monkeypatch, sysconf):
    monkeypatch.setattr(os, "sysconf", sysconf)
    monkeypatch.setattr(os, "getgrouplist", lambda name, gid: list(range(40)))
    assert len(supplementary_groups("admin", 20)) == 16  # bad sysconf -> 16
    monkeypatch.setattr(os, "getgrouplist", lambda name, gid: (_ for _ in ()).throw(OSError()))
    assert supplementary_groups("ghost", 20) == [20]


# --- PID tree -------------------------------------------------------------------------------

def test_pid_tree_remembers_exited_children_and_excludes_tcpdump():
    kids = {100: [101, 999], 101: [102]}
    tree = PidTree(100, exclude={999}, children=lambda p: kids.get(p, []))
    tree.refresh()
    assert tree.pids == {100, 101, 102}
    kids.clear()  # 101 exited, 102 got reparented to launchd: still counts as ours
    kids[1] = [102]
    tree.refresh()
    assert tree.pids == {100, 101, 102}


@darwin_only
def test_run_target_tracks_real_children():
    code = "import subprocess, sys; subprocess.run(['sleep', '0.3']); sys.exit(3)"
    result = run_target([sys.executable, "-c", code], popen_kwargs={})
    assert result.returncode == 3 and not result.interrupted
    assert len(result.pids) >= 2  # python + sleep


# --- attribution + passive DNS cache -------------------------------------------------------

CURL, MDNS, CHROME = 0, 1, 2  # PIB indexes
PROCS = [(4242, "curl"), (468, "mDNSResponder"), (777, "Google Chrome He")]
L, R = b.LOCAL, b.RESOLVER


def _udp(src, dst, sport, dport, payload):
    return b.ether(b.ipv4(src, dst, 17, b.udp(sport, dport, payload)))


def _tcp(dst, sport, payload=b"", flags=b.ACK | b.PSH):
    return b.ether(b.ipv4(L, dst, 6, b.tcp(sport, 443, payload, flags=flags)))


def macos_like_capture() -> bytes:
    """What pktap shows when curl resolves through mDNSResponder, with Chrome chatting too."""
    frames = [
        # curl's lookup: query has no process info at all, reply is mDNSResponder-for-curl
        (1.00, _udp(L, R, 60001, 53, b.dns_query("example.com")), None, None),
        (1.01, _udp(R, L, 53, 60001, b.dns_response("example.com", [b.EXAMPLE_IP])), MDNS, CURL),
        # Chrome's lookup, also via mDNSResponder: not ours, but its answer is cached
        (1.02, _udp(L, R, 60002, 53, b.dns_query("tracker.chrome.test")), None, None),
        (1.03, _udp(R, L, 53, 60002, b.dns_response("tracker.chrome.test", ["34.1.1.1"])),
         MDNS, CHROME),
        # mDNSResponder reply with no effective pid at all
        (1.04, _udp(R, L, 53, 60003, b.dns_response("cdn.example.net", ["34.2.2.2"])),
         MDNS, None),
        # curl's connections
        (1.10, _tcp(b.EXAMPLE_IP, 50001, flags=b.SYN), CURL, None),
        (1.11, _tcp(b.EXAMPLE_IP, 50001, b.tls_client_hello("example.com")), CURL, None),
        (1.12, _tcp("34.1.1.1", 50002, flags=b.SYN), CURL, None),
        (1.13, _tcp("34.2.2.2", 50003, flags=b.SYN), CURL, None),
        # inbound packet stamped kernel_task, effective pid curl
        (1.14, b.ether(b.ipv4(b.EXAMPLE_IP, L, 6, b.tcp(443, 50001, flags=b.ACK))), None, CURL),
        # Chrome's own traffic
        (1.20, _tcp("142.250.1.1", 50004, b.tls_client_hello("www.google.com")), CHROME, None),
    ]
    return b.pcapng(frames, procs=PROCS)


def _target_flows(pids):
    flows, _ = build_flows(read_packets(io.BytesIO(macos_like_capture())))
    return select_flows(flows, pids)


def test_pid_or_epid_attribution_without_background_noise():
    flows = _target_flows({4242})
    by_dst = {(f.dst, f.dst_port): f for f in flows}
    assert set(by_dst) == {(R, 53), (b.EXAMPLE_IP, 443), ("34.1.1.1", 443), ("34.2.2.2", 443)}
    dns = by_dst[(R, 53)]
    assert dns.dns_queries == ["example.com"] and dns.pids == {468} and dns.epids == {4242}
    tls = by_dst[(b.EXAMPLE_IP, 443)]
    assert tls.sni == "example.com" and tls.packets == 3  # SYN, hello, kernel_task inbound


def test_mdnsresponder_answers_correlate_without_false_positives():
    flows = _target_flows({4242})
    violations = evaluate(flows, Policy())
    reasons = {(v.flow.dst, v.flow.dst_port): v.reason for v in violations}
    assert reasons[(R, 53)] == "DNS lookup of example.com"
    assert not any("tracker.chrome.test" in r or "cdn.example.net" in r for r in reasons.values())
    assert all(RAW_IP_NO_DNS not in f.flags for f in flows)
    by_dst = {f.dst: f for f in flows}
    assert by_dst["34.1.1.1"].dns_names == ["tracker.chrome.test"]
    assert by_dst["34.2.2.2"].dns_names == ["cdn.example.net"]


def test_cached_lookup_with_sni_is_not_raw_ip():
    frames = [(1.0, _tcp(b.EXAMPLE_IP, 50001, b.tls_client_hello("example.com")), 0, None)]
    flows, _ = build_flows(read_packets(io.BytesIO(b.pcapng(frames, procs=PROCS[:1]))))
    evaluate(flows, Policy())
    assert RAW_IP_NO_DNS not in flows[0].flags


def test_inspect_pid_filter(tmp_path, capsys):
    path = tmp_path / "mac.pcapng"
    path.write_bytes(macos_like_capture())
    out = tmp_path / "r.json"
    allow = ["--allow-host", "example.com", "--allow-host", "*.test",
             "--allow-host", "*.example.net"]
    assert main(["inspect", str(path), "--pid", "4242", *allow, "--json", str(out)]) == 0
    assert "google" not in capsys.readouterr().out


# --- tcpdump streaming + tee ----------------------------------------------------------------

def _fake_tcpdump(tmp_path, data: bytes, banner: str = "listening on pktap,all\n",
                  exit_code: int | None = None, apple_buffering: bool = True,
                  stats: str = "") -> list[str]:
    """Mimics Apple tcpdump: with apple_buffering, nothing reaches stdout until SIGUSR2,
    and SIGTERM exits without flushing, printing `stats` to stderr on the way out."""
    blob = tmp_path / "stream.bin"
    blob.write_bytes(data)
    script = tmp_path / "fake_tcpdump.py"
    script.write_text(textwrap.dedent(f"""
        import os, signal, sys, time
        def flush(*_):
            sys.stdout.buffer.write(open({str(blob)!r}, "rb").read()); sys.stdout.flush()
        def term(*_):
            sys.stderr.write({stats!r}); sys.stderr.flush(); os._exit(0)
        signal.signal(signal.SIGTERM, term)
        sys.stderr.write({banner!r}); sys.stderr.flush()
        if {exit_code!r} is not None:
            sys.exit({exit_code!r})
        if {apple_buffering!r}:
            signal.signal(signal.SIGUSR2, flush)
        else:
            flush()
        time.sleep(30)
    """))
    return [sys.executable, str(script)]


def test_capture_streams_and_tees_to_save_pcap(tmp_path):
    data = macos_like_capture()
    saved = tmp_path / "evidence.pcapng"
    cap = PktapCapture(str(saved), cmd=_fake_tcpdump(tmp_path, data))
    cap.start()
    assert cap.pid is not None
    packets = cap.stop(drain=0.2)
    assert len(packets) == 11 and packets[1].comm == "mDNSResponder" and packets[1].epid == 4242
    assert saved.read_bytes() == data  # byte-for-byte what tcpdump wrote


def test_capture_ready_from_stream_without_banner(tmp_path):
    cap = PktapCapture(cmd=_fake_tcpdump(tmp_path, macos_like_capture(), banner="",
                                         apple_buffering=False))
    cap.start()
    assert len(cap.stop(drain=0.2)) == 11


def test_capture_without_flush_gives_clear_error(tmp_path, monkeypatch):
    """The live bug: tcpdump says it's listening but never writes. Error must say why."""
    import snitch.capture.base as base

    monkeypatch.setattr(base.signal, "SIGUSR2", signal.SIGWINCH)  # flush signal goes nowhere
    cmd = _fake_tcpdump(tmp_path, macos_like_capture(), stats="11 packets captured\n")
    cap = PktapCapture(cmd=cmd)
    cap.start()
    with pytest.raises(CaptureError, match=r"after 0 bytes.*tcpdump exit 0: listening on"):
        cap.stop(drain=0.05)


@pytest.mark.parametrize("stats", ["", "3 packets captured\n"])
def test_silent_stream_is_an_error_unless_tcpdump_saw_zero(tmp_path, stats):
    cap = PktapCapture(cmd=_fake_tcpdump(tmp_path, b"", stats=stats))
    cap.start()
    with pytest.raises(CaptureError, match="after 0 bytes"):
        cap.stop(drain=0.05)


ZERO_STATS = "0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n"


def test_zero_packet_save_pcap_is_valid_and_inspects_clean(tmp_path, capsys):
    saved = tmp_path / "quiet.pcapng"
    cap = PktapCapture(str(saved), cmd=_fake_tcpdump(tmp_path, b"", stats=ZERO_STATS))
    cap.start()
    assert cap.stop(drain=0.05) == []
    assert saved.read_bytes()[:4] == b"\x0a\x0d\x0d\x0a"
    with saved.open("rb") as fh:
        assert list(read_packets(fh)) == []
    capsys.readouterr()
    assert main(["inspect", str(saved)]) == 0
    assert "CLEAN" in capsys.readouterr().out


def test_silent_failure_with_save_pcap_still_errors(tmp_path):
    saved = tmp_path / "broken.pcapng"
    cap = PktapCapture(str(saved), cmd=_fake_tcpdump(tmp_path, b"", stats=""))
    cap.start()
    with pytest.raises(CaptureError, match="after 0 bytes"):
        cap.stop(drain=0.05)
    assert saved.read_bytes() == b""  # no fake "clean" evidence file


def test_zero_packets_captured_is_a_clean_empty_capture(tmp_path):
    stats = "0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n"
    cap = PktapCapture(cmd=_fake_tcpdump(tmp_path, b"", stats=stats))
    cap.start()
    assert cap.stop(drain=0.05) == []


def test_capture_start_failure_reports_stderr(tmp_path):
    cmd = _fake_tcpdump(tmp_path, b"", banner="tcpdump: pktap: Permission denied\n", exit_code=1)
    with pytest.raises(CaptureError, match="Permission denied"):
        PktapCapture(cmd=cmd, ready_timeout=2).start()


def test_capture_missing_binary():
    with pytest.raises(CaptureError, match="cannot start"):
        PktapCapture(cmd=["/nonexistent/tcpdump"]).start()


# --- CLI guards -----------------------------------------------------------------------------

def test_run_needs_a_command(capsys):
    assert main(["run"]) == 2
    assert "nothing to run" in capsys.readouterr().err


@pytest.mark.parametrize("exc", [ValueError("too many extra_groups"),
                                 PermissionError(1, "Operation not permitted")])
def test_run_spawn_failure_stops_capture_and_exits_2(monkeypatch, capsys, exc):
    import snitch.capture.macos_pktap as pktap
    import snitch.cli as cli

    stopped = []

    class FakeCapture:
        pid = 12345

        def __init__(self, save_pcap=None):
            pass

        def start(self):
            pass

        def poll(self, pids):
            pass

        def stop(self, drain=0.25):
            stopped.append(True)
            return []

    def boom(*args, **kwargs):
        raise exc

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(pktap, "PktapCapture", FakeCapture)
    monkeypatch.setattr(cli, "run_target", boom)
    assert main(["run", "--", "curl", "https://example.com"]) == 2
    assert stopped == [True]
    err = capsys.readouterr().err
    assert err.startswith("snitch: error: cannot run curl:") and "Traceback" not in err


@pytest.mark.skipif(os.geteuid() == 0, reason="checks the non-root path")
def test_run_without_root_exits_2(capsys):
    assert main(["run", "--", "true"]) == 2
    assert "sudo" in capsys.readouterr().err
