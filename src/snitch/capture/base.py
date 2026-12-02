"""Live capture: the backend interface plus the tcpdump streaming both platforms share."""

from __future__ import annotations

import re
import signal
import subprocess
import threading
import time
from typing import BinaryIO, Protocol

from snitch.capture.pcap_reader import PcapError, empty_pcapng, read_packets
from snitch.models import RawPacket

FLUSH_WAIT = 0.2  # seconds between the SIGUSR2 flush and SIGTERM


class CaptureError(RuntimeError):
    """Capture could not start or died. The CLI maps this to exit code 2."""


class CaptureBackend(Protocol):
    pid: int | None  # helper process (tcpdump) to exclude from attribution

    def start(self) -> None:
        """Block until packets are actually being captured. Raise CaptureError if not."""

    def poll(self, pids: set[int]) -> None:
        """Called on every tracker tick with the target's current process tree."""

    def stop(self, drain: float = 0.25) -> list[RawPacket]:
        """Wait `drain` seconds for in-flight packets, end the capture, return everything.
        Returned packets carry pid/comm wherever the backend could attribute them."""


class _Tee:
    """File-like wrapper: every byte read from src is also written to sink."""

    def __init__(self, src: BinaryIO, sink: BinaryIO | None, on_data):
        self._src, self._sink, self._on_data = src, sink, on_data
        self.bytes_read = 0

    def read(self, n: int) -> bytes:
        data = self._src.read(n)
        if data:
            self.bytes_read += len(data)
            self._on_data()
            if self._sink is not None:
                self._sink.write(data)
        return data


class TcpdumpCapture:
    """Streams `tcpdump ... -w -` into RawPackets, optionally teeing raw bytes to a file.

    Subclasses set DEFAULT_CMD and may override poll() (called by the process tracker on
    every tick with the current target pids) and stop() (to post-process packets).
    """

    DEFAULT_CMD: list[str] = []
    SAVES_PROCESS_INFO = True  # does --save-pcap keep per-packet pids for a later --pid replay?

    def __init__(self, save_pcap: str | None = None, cmd: list[str] | None = None,
                 ready_timeout: float = 5.0):
        self.cmd = cmd or self.DEFAULT_CMD
        self.save_pcap = save_pcap
        self.ready_timeout = ready_timeout
        self.pid: int | None = None
        self.packets: list[RawPacket] = []
        self._proc: subprocess.Popen | None = None
        self._sink: BinaryIO | None = None
        self._ready = threading.Event()
        self._stderr: list[str] = []
        self._error: Exception | None = None
        self._threads: list[threading.Thread] = []
        self._tee: _Tee | None = None

    def start(self) -> None:
        if self.save_pcap:
            try:
                self._sink = open(self.save_pcap, "wb")  # noqa: SIM115 (closed in stop)
            except OSError as e:
                raise CaptureError(f"cannot write {self.save_pcap}: {e.strerror}") from e
        try:
            # Own session: the user's Ctrl+C goes to the target, not to tcpdump mid-capture.
            self._proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, start_new_session=True)
        except OSError as e:
            self._close_sink()
            raise CaptureError(f"cannot start {self.cmd[0]}: {e.strerror}") from e
        self.pid = self._proc.pid
        self._threads = [threading.Thread(target=self._read_stderr, daemon=True),
                         threading.Thread(target=self._read_packets, daemon=True)]
        for t in self._threads:
            t.start()

        # Ready = tcpdump says "listening on", or the pcapng header has already arrived.
        deadline = time.monotonic() + self.ready_timeout
        while not self._ready.wait(0.02):
            if self._proc.poll() is not None or time.monotonic() > deadline:
                self._shutdown()
                detail = "".join(self._stderr).strip() or f"exit code {self._proc.returncode}"
                raise CaptureError(f"tcpdump did not start capturing: {detail}")

    def stop(self, drain: float = 0.25) -> list[RawPacket]:
        if self._proc is None:
            return self.packets
        time.sleep(drain)
        if self._proc.poll() is None:
            # Apple's pktap/pcapng writer ignores -U and does not flush on SIGTERM, so a
            # short run would hand us zero bytes. SIGUSR2 is tcpdump's "flush now" signal
            # (on Linux too, where -U already flushes and this is a no-op).
            self._proc.send_signal(signal.SIGUSR2)
            time.sleep(FLUSH_WAIT)
        if self._proc.poll() is None:
            self._proc.terminate()
        self._shutdown()
        if self._error is not None and self._nothing_captured():
            # Quiet run: Apple tcpdump wrote no header at all, so give --save-pcap a real one.
            if self.save_pcap:
                with open(self.save_pcap, "wb") as fh:
                    fh.write(empty_pcapng())
            return self.packets
        if self._error is not None:
            got = self._tee.bytes_read if self._tee else 0
            stderr = " ".join(line.strip() for line in self._stderr if line.strip())
            raise CaptureError(f"capture stream broke after {got} bytes ({self._error}); "
                               f"tcpdump exit {self._proc.returncode}: {stderr or 'no stderr'}")
        return self.packets

    def poll(self, pids: set[int]) -> None:
        """Hook for backends that must look at live processes during capture."""

    def _nothing_captured(self) -> bool:
        """True only if we got zero bytes AND tcpdump itself says it captured zero packets.
        Never infer "clean" from silence alone: that is what a flush bug looks like too."""
        if self._tee is not None and self._tee.bytes_read:
            return False
        stats = re.search(r"(\d+) packets? captured", "".join(self._stderr))
        return stats is not None and stats.group(1) == "0"

    def _read_stderr(self) -> None:
        for line in iter(self._proc.stderr.readline, b""):
            text = line.decode(errors="replace")
            self._stderr.append(text)
            if "listening on" in text:
                self._ready.set()

    def _read_packets(self) -> None:
        try:
            self._tee = _Tee(self._proc.stdout, self._sink, self._ready.set)
            for pkt in read_packets(self._tee):
                self.packets.append(pkt)
        except PcapError as e:
            if self._ready.is_set():  # if it never started, start() reports stderr instead
                self._error = e

    def _shutdown(self) -> None:
        """Wait for tcpdump (killing it if stuck), finish the reader threads, close pipes."""
        try:
            self._proc.wait(2)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()
        for t in self._threads:
            t.join(2)
        self._proc.stdout.close()
        self._proc.stderr.close()
        self._close_sink()

    def _close_sink(self) -> None:
        if self._sink is not None:
            self._sink.close()
            self._sink = None
