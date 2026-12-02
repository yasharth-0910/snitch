"""Linux /proc attribution, tested offline against a fake /proc tree built in tmp_path."""

import ipaddress
import os
from functools import partial
from pathlib import Path

import pytest

import snitch.capture.linux_proc as lp
from snitch.capture import make_capture
from snitch.capture.base import CaptureError
from snitch.capture.linux_proc import (
    LinuxProcCapture,
    ProcSocketMapper,
    parse_hex_addr,
    parse_net_table,
    proc_children,
    proc_comm,
    socket_inodes,
)
from snitch.capture.macos_pktap import PktapCapture
from snitch.flows import build_flows, select_flows
from snitch.process import PidTree, list_children
from tests.fixtures import builders as b
from tests.test_run import _fake_tcpdump

HEADER = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  "
          "timeout inode\n")


def enc(addr: str) -> str:
    """Inverse of parse_hex_addr: how a little-endian kernel prints an address."""
    raw = ipaddress.ip_address(addr).packed
    words = [raw[i:i + 4][::-1] for i in range(0, len(raw), 4)]
    return b"".join(words).hex().upper()


def line(n: int, lip: str, lport: int, rip: str, rport: int, inode: int, st: str = "01") -> str:
    return (f"{n:4}: {enc(lip)}:{lport:04X} {enc(rip)}:{rport:04X} {st} 00000000:00000000 "
            f"00:00000000 00000000  1000        0 {inode} 1 0000000000000000 20 4 30 10 -1\n")


# --- address + table parsing ----------------------------------------------------------------

@pytest.mark.parametrize("hexaddr,ip", [
    ("0100007F", "127.0.0.1"),
    ("1401A8C0", "192.168.1.20"),
    ("00000000", "0.0.0.0"),
    ("00000000000000000000000001000000", "::1"),
    ("00000000000000000000000000000000", "::"),
    ("0000000000000000FFFF00000100007F", "127.0.0.1"),  # v4-mapped on a dual-stack socket
])
def test_parse_hex_addr(hexaddr, ip):
    assert parse_hex_addr(hexaddr) == ip


@pytest.mark.parametrize("ip", ["93.184.215.14", "2001:db8::1", "2606:4700:4700::1111",
                                "fe80::1:2:3:4"])
def test_parse_hex_addr_roundtrip(ip):
    assert parse_hex_addr(enc(ip)) == ip


def test_parse_hex_addr_rejects_bad_length():
    with pytest.raises(ValueError):
        parse_hex_addr("0100")


def test_parse_net_table_skips_header_and_junk():
    text = (HEADER
            + line(0, "192.168.1.20", 50500, "93.184.215.14", 443, 111)
            + line(1, "0.0.0.0", 8080, "0.0.0.0", 0, 112, st="0A")
            + "   2: garbage line\n"
            + "   3: ZZZZ:0050 00000000:0000 0A 0 0 0 0 0 999\n")
    entries = parse_net_table(text, "tcp")
    assert [(e.local_ip, e.local_port, e.remote_ip, e.remote_port, e.inode) for e in entries] == [
        ("192.168.1.20", 50500, "93.184.215.14", 443, 111),
        ("0.0.0.0", 8080, "0.0.0.0", 0, 112),
    ]
    v6 = parse_net_table(HEADER + line(0, "2001:db8::5", 40000, "2606:4700::1", 443, 7), "tcp")
    assert (v6[0].local_ip, v6[0].remote_ip, v6[0].remote_port) == ("2001:db8::5",
                                                                    "2606:4700::1", 443)


# --- fake /proc -----------------------------------------------------------------------------

@pytest.fixture
def proc(tmp_path) -> Path:
    """pid 100 (python3) -> 101, 102; 101 has a second thread whose child is 104.
    100 holds a TCP socket to example.com (111) and an unconnected UDP socket (222).
    pid 500 (untracked) holds socket 333."""
    root = tmp_path / "proc"

    def task(pid, tid, children):
        d = root / str(pid) / "task" / str(tid)
        d.mkdir(parents=True)
        (d / "children").write_text(" ".join(map(str, children)) + (" " if children else ""))

    def fds(pid, targets):
        d = root / str(pid) / "fd"
        d.mkdir(parents=True)
        for n, target in enumerate(targets):
            os.symlink(target, d / str(n))

    task(100, 100, [101, 102])
    task(101, 101, [])
    task(101, 103, [104])
    task(102, 102, [])
    task(104, 104, [])
    fds(100, ["/dev/null", "pipe:[9]", "socket:[111]", "socket:[222]", "anon_inode:[eventfd]"])
    fds(500, ["socket:[333]"])
    (root / "100" / "comm").write_text("python3\n")
    (root / "500" / "comm").write_text("sshd\n")
    net = root / "net"
    net.mkdir()
    (net / "tcp").write_text(HEADER + line(0, b.LOCAL, 50500, b.EXAMPLE_IP, 443, 111))
    (net / "udp").write_text(HEADER + line(0, "0.0.0.0", 53001, "0.0.0.0", 0, 222, st="07"))
    (net / "tcp6").write_text(HEADER + line(0, "2001:db8::5", 40000, "2606:4700::1", 443, 333))
    return root


def test_socket_inodes_and_comm(proc):
    assert socket_inodes(100, proc) == {111, 222}
    assert socket_inodes(999, proc) == set()  # gone process
    assert proc_comm(100, proc) == "python3" and proc_comm(999, proc) is None


def test_children_and_descendant_tree(proc):
    assert sorted(proc_children(100, proc)) == [101, 102]
    assert proc_children(101, proc) == [104]  # found via the second thread
    tree = PidTree(100, children=partial(proc_children, proc_root=proc))
    tree.refresh()
    assert tree.pids == {100, 101, 102, 104}


def test_list_children_uses_proc_on_linux(proc, monkeypatch):
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(lp, "PROC", proc)
    assert sorted(list_children(100)) == [101, 102]


def test_mapper_matches_connected_and_unconnected_sockets(proc):
    m = ProcSocketMapper(proc)
    m.poll({100, 101})
    owner = (100, "python3")
    assert m.lookup("tcp", b.LOCAL, 50500, b.EXAMPLE_IP, 443) == owner  # outbound
    assert m.lookup("tcp", b.EXAMPLE_IP, 443, b.LOCAL, 50500) == owner  # reply
    assert m.lookup("udp", b.LOCAL, 53001, b.RESOLVER, 53) == owner     # port fallback
    assert m.lookup("udp", b.RESOLVER, 53, b.LOCAL, 53001) == owner
    assert m.lookup("tcp", "2001:db8::5", 40000, "2606:4700::1", 443) is None  # pid 500's
    assert m.lookup("tcp", b.LOCAL, 40001, "1.2.3.4", 443) is None


def test_mapper_remembers_closed_sockets(proc):
    m = ProcSocketMapper(proc)
    m.poll({100})
    (proc / "net" / "udp").write_text(HEADER)  # DNS socket closed after the lookup
    m.poll({100})
    assert m.lookup("udp", b.LOCAL, 53001, b.RESOLVER, 53) == (100, "python3")


# --- end to end with a fake tcpdump ---------------------------------------------------------

def test_linux_capture_attributes_packets(proc, tmp_path):
    def sll(frames):
        return [(ts, b.sll(data[14:])) for ts, data in frames]  # swap Ethernet for SLL

    unrelated = (2.0, b.ether(b.ipv4(b.LOCAL, "1.2.3.4", 6, b.tcp(40000, 443, flags=b.SYN))))
    stream = b.pcap(sll(b.curl_example_frames() + [unrelated]), linktype=113)
    cap = LinuxProcCapture(cmd=_fake_tcpdump(tmp_path, stream, apple_buffering=False),
                           proc_root=proc)
    cap.start()
    cap.poll({100})
    packets = cap.stop(drain=0.2)
    assert [p.pid for p in packets] == [100] * 5 + [None]
    flows = select_flows(build_flows(packets)[0], {100})
    assert {(f.dst, f.dst_port) for f in flows} == {(b.RESOLVER, 53), (b.EXAMPLE_IP, 443)}
    assert all(f.comms == {"python3"} for f in flows)


def test_inspect_pid_on_capture_without_process_info_refuses(tmp_path, capsys):
    """A Linux --save-pcap has no pids. --pid must not silently filter it down to CLEAN."""
    from snitch.cli import main

    path = tmp_path / "linux.pcap"
    path.write_bytes(b.pcap([(ts, b.sll(d[14:])) for ts, d in b.curl_example_frames()], 113))
    assert main(["inspect", str(path)]) == 1
    capsys.readouterr()
    assert main(["inspect", str(path), "--pid", "100"]) == 2
    assert "no per-process info" in capsys.readouterr().err
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b.pcap([], 113))
    assert main(["inspect", str(empty), "--pid", "100"]) == 0  # nothing to hide: really clean


def test_linux_replay_hint_drops_pid(tmp_path, monkeypatch, capsys):
    import snitch.cli as cli
    from snitch.process import TargetResult

    monkeypatch.setattr(cli, "make_capture", lambda save_pcap=None: _Quiet(save_pcap))
    monkeypatch.setattr(cli, "run_target", lambda cmd, **kw: TargetResult(0, {100}))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_UID", raising=False)
    saved = tmp_path / "l.pcap"
    assert cli.main(["run", "--save-pcap", str(saved), "--", "true"]) == 0
    out = capsys.readouterr().out
    assert f"replay this run: snitch inspect {saved}\n" in out and "--pid" not in out
    assert "no per-process info" in out


class _Quiet(LinuxProcCapture):
    """Linux backend that skips tcpdump entirely."""

    def start(self):
        pass

    def stop(self, drain=0.25):
        return []


# --- backend selector -----------------------------------------------------------------------

def test_backend_selector():
    assert isinstance(make_capture(platform="darwin"), PktapCapture)
    linux = make_capture("/tmp/x.pcap", platform="linux")
    assert isinstance(linux, LinuxProcCapture) and linux.save_pcap == "/tmp/x.pcap"
    assert linux.cmd == ["tcpdump", "-i", "any", "-U", "-w", "-"]
    with pytest.raises(CaptureError, match="unsupported OS 'win32'"):
        make_capture(platform="win32")
