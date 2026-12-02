"""Linux live capture: `tcpdump -i any` plus a /proc socket-inode -> pid mapper.

Linux packets carry no process info, so while the target runs the tracker calls poll() with
its process tree. Each poll reads the tree's `socket:[inode]` fds and the kernel socket
tables in /proc/net, and remembers which (proto, local, remote) tuple belonged to which pid.
After capture, stop() stamps that pid/comm onto every packet it can match.

Every function takes `proc_root` so tests can point it at a fake /proc built in tmp_path.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path

from snitch.capture.base import TcpdumpCapture
from snitch.models import RawPacket
from snitch.parsers.ip import parse_ip
from snitch.parsers.link import parse_link
from snitch.parsers.transport import parse_tcp, parse_udp

PROC = Path("/proc")
TCPDUMP_CMD = ["tcpdump", "-i", "any", "-U", "-w", "-"]
NET_TABLES = (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp"))
_SOCKET_LINK = re.compile(r"^socket:\[(\d+)\]$")

Owner = tuple[int, str | None]  # (pid, comm)


@dataclass(frozen=True, slots=True)
class SocketEntry:
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    inode: int


def _root(proc_root: Path | None) -> Path:
    return proc_root if proc_root is not None else PROC


def parse_hex_addr(text: str) -> str:
    """/proc/net address -> IP string.

    IPv4 is one 32-bit word, IPv6 four 32-bit words, each printed in host byte order.
    ponytail: assumes a little-endian host (x86, arm64); big-endian Linux would need no swap.
    """
    raw = bytes.fromhex(text)
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    if len(raw) == 16:
        addr = ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
        return str(addr.ipv4_mapped or addr)  # dual-stack sockets show v4 peers as ::ffff:a.b.c.d
    raise ValueError(f"bad /proc/net address {text!r}")


def parse_net_table(text: str, proto: str) -> list[SocketEntry]:
    """Parse /proc/net/{tcp,tcp6,udp,udp6}. Malformed lines are skipped."""
    out = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        try:
            lip, lport = fields[1].split(":")
            rip, rport = fields[2].split(":")
            out.append(SocketEntry(proto, parse_hex_addr(lip), int(lport, 16),
                                   parse_hex_addr(rip), int(rport, 16), int(fields[9])))
        except ValueError:
            continue
    return out


def read_sockets(proc_root: Path | None = None) -> list[SocketEntry]:
    out = []
    for name, proto in NET_TABLES:
        try:
            text = (_root(proc_root) / "net" / name).read_text()
        except OSError:
            continue
        out += parse_net_table(text, proto)
    return out


def socket_inodes(pid: int, proc_root: Path | None = None) -> set[int]:
    """Inodes of every socket fd the process has open. Gone/forbidden processes -> empty."""
    inodes = set()
    try:
        fds = list((_root(proc_root) / str(pid) / "fd").iterdir())
    except OSError:
        return inodes
    for fd in fds:
        try:
            m = _SOCKET_LINK.match(os.readlink(fd))
        except OSError:
            continue
        if m:
            inodes.add(int(m.group(1)))
    return inodes


def proc_comm(pid: int, proc_root: Path | None = None) -> str | None:
    try:
        return (_root(proc_root) / str(pid) / "comm").read_text().strip() or None
    except OSError:
        return None


def proc_children(pid: int, proc_root: Path | None = None) -> list[int]:
    """Direct children of pid, from every thread's /proc/<pid>/task/<tid>/children."""
    kids: list[int] = []
    try:
        tasks = list((_root(proc_root) / str(pid) / "task").iterdir())
    except OSError:
        return kids
    for task in tasks:
        try:
            kids += [int(k) for k in (task / "children").read_text().split()]
        except (OSError, ValueError):
            continue
    return kids


class ProcSocketMapper:
    """Remembers every socket the tracked processes ever held, so packets can be matched
    after short-lived sockets (DNS lookups) are already closed."""

    def __init__(self, proc_root: Path | None = None):
        self.proc_root = proc_root
        self.exact: dict[tuple[str, str, int, str, int], Owner] = {}
        self.by_port: dict[tuple[str, int], Owner] = {}

    def poll(self, pids: set[int]) -> None:
        owners: dict[int, Owner] = {}
        for pid in pids:
            comm = proc_comm(pid, self.proc_root)
            for inode in socket_inodes(pid, self.proc_root):
                owners[inode] = (pid, comm)
        if not owners:
            return
        for s in read_sockets(self.proc_root):
            owner = owners.get(s.inode)
            if owner is None:
                continue
            # ponytail: a port the target freed and someone else reused later in the same
            # capture keeps the target's name. Fine for minutes-long audits.
            self.by_port[(s.proto, s.local_port)] = owner
            if s.remote_port:
                self.exact[(s.proto, s.local_ip, s.local_port, s.remote_ip, s.remote_port)] = owner

    def lookup(self, proto: str, src: str, sport: int, dst: str, dport: int) -> Owner | None:
        """Connected sockets match on the full tuple in either direction; unconnected UDP
        (a resolver library's sendto) only knows its local port."""
        owner = self.exact.get((proto, src, sport, dst, dport))
        owner = owner or self.exact.get((proto, dst, dport, src, sport))
        return owner or self.by_port.get((proto, sport)) or self.by_port.get((proto, dport))


def attribute(packet: RawPacket, mapper: ProcSocketMapper) -> RawPacket:
    frame = parse_link(packet.linktype, packet.data)
    ip = parse_ip(frame.payload) if frame else None
    if ip is None or ip.proto not in (6, 17):
        return packet
    seg = parse_tcp(ip.payload) if ip.proto == 6 else parse_udp(ip.payload)
    if seg is None:
        return packet
    owner = mapper.lookup(seg.proto, ip.src, seg.src_port, ip.dst, seg.dst_port)
    return replace(packet, pid=owner[0], comm=owner[1]) if owner else packet


class LinuxProcCapture(TcpdumpCapture):
    DEFAULT_CMD = TCPDUMP_CMD
    SAVES_PROCESS_INFO = False  # pids live only in memory; the saved pcap is plain tcpdump

    def __init__(self, save_pcap: str | None = None, cmd: list[str] | None = None,
                 ready_timeout: float = 5.0, proc_root: Path | None = None):
        super().__init__(save_pcap, cmd, ready_timeout)
        self.mapper = ProcSocketMapper(proc_root)

    def poll(self, pids: set[int]) -> None:
        self.mapper.poll(pids)

    def stop(self, drain: float = 0.25) -> list[RawPacket]:
        return [attribute(p, self.mapper) for p in super().stop(drain)]
