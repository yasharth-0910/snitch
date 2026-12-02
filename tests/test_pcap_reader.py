import io

import pytest

from snitch.capture.pcap_reader import PcapError, read_packets
from tests.fixtures import builders as b

FRAME = b.ether(b.ipv4("10.0.0.2", "8.8.8.8", 17, b.udp(1, 53, b.dns_query("a.com"))))


class Trickle(io.RawIOBase):
    """Pipe-like stream that returns at most 3 bytes per read."""

    def __init__(self, data: bytes):
        self._buf = io.BytesIO(data)

    def read(self, n=-1):
        return self._buf.read(min(n, 3) if n and n > 0 else 3)


@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("nanos", [False, True])
def test_classic_pcap(endian, nanos):
    data = b.pcap([(1.5, FRAME), (2.25, FRAME[:30])], linktype=1, endian=endian, nanos=nanos)
    pkts = list(read_packets(io.BytesIO(data)))
    assert [p.ts for p in pkts] == pytest.approx([1.5, 2.25])
    assert pkts[0].linktype == 1 and pkts[0].data == FRAME and len(pkts[1].data) == 30


def test_classic_pcap_truncated_tail_stops_cleanly():
    data = b.pcap([(1.0, FRAME), (2.0, FRAME)])
    assert len(list(read_packets(io.BytesIO(data[:-5])))) == 1


def test_streaming_short_reads():
    data = b.pcap([(1.0, FRAME)] * 5)
    assert len(list(read_packets(Trickle(data)))) == 5


def test_bad_magic_and_empty():
    with pytest.raises(PcapError):
        list(read_packets(io.BytesIO(b"PK\x03\x04 not a pcap")))
    with pytest.raises(PcapError):
        list(read_packets(io.BytesIO(b"")))


@pytest.mark.parametrize("endian", ["<", ">"])
def test_pcapng_apple_process_info(endian):
    data = b.pcapng(
        [(10.0, FRAME, 0, None), (11.0, FRAME, 1, 0), (12.0, FRAME, None, None)],
        procs=[(501, "python3"), (777, "curl")],
        endian=endian,
    )
    pkts = list(read_packets(io.BytesIO(data)))
    assert [(p.pid, p.comm, p.epid, p.ecomm) for p in pkts] == [
        (501, "python3", None, None),
        (777, "curl", 501, "python3"),
        (None, None, None, None),
    ]
    assert pkts[0].ts == pytest.approx(10.0) and pkts[0].data == FRAME


def test_pcapng_tsresol_and_unknown_blocks():
    unknown = b._block(0x00000BAD, b"\x00" * 8, "<")
    data = b.pcapng([(3.000000123, FRAME, None, None)], tsresol=9, extra_blocks=unknown)
    (pkt,) = read_packets(io.BytesIO(data))
    assert pkt.ts == pytest.approx(3.000000123, abs=1e-9)


def test_pcapng_simple_packet_block():
    spb = b._block(3, (len(FRAME)).to_bytes(4, "little") + b._pad4(FRAME), "<")
    data = b.pcapng([], extra_blocks=spb)
    (pkt,) = read_packets(io.BytesIO(data))
    assert pkt.data == FRAME and pkt.linktype == 1


def test_pcapng_new_section_resets_process_table():
    first = b.pcapng([(1.0, FRAME, 0, None)], procs=[(1, "a")])
    second = b.pcapng([(2.0, FRAME, 0, None)])  # PIB index 0 is unknown in this section
    pkts = list(read_packets(Trickle(first + second)))
    assert [p.pid for p in pkts] == [1, None]


def test_pcapng_corrupt_block_length():
    data = bytearray(b.pcapng([(1.0, FRAME, None, None)]))
    # Second block is the IDB right after the 28-byte SHB; give it a bogus length.
    data[28 + 4:28 + 8] = (7).to_bytes(4, "little")
    with pytest.raises(PcapError):
        list(read_packets(io.BytesIO(bytes(data))))
