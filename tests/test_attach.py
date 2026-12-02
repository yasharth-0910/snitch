"""snitch attach, offline: real target processes, fake capture backend, no sudo."""

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import snitch.cli as cli
from snitch.cli import main
from snitch.models import RawPacket
from snitch.process import TargetResult, watch_pid
from tests.fixtures import builders as b


def _curl_packets(pid):
    return [RawPacket(ts, 1, d, pid=pid, comm="curl") for ts, d in b.curl_example_frames()]


def _loopback_packets(pid):
    return [RawPacket(ts, 1, d, pid=pid, comm="ollama") for ts, d in b.loopback_frames()]


@pytest.fixture
def target():
    """Start a real process to attach to. Reaped in a thread so it doesn't linger as a zombie
    (a real attach target is someone else's child, and its parent reaps it)."""
    procs = []

    def spawn(seconds: float) -> subprocess.Popen:
        p = subprocess.Popen(["sleep", str(seconds)])
        threading.Thread(target=p.wait, daemon=True).start()
        procs.append(p)
        return p

    yield spawn
    for p in procs:
        if p.poll() is None:
            p.kill()


@pytest.fixture
def fake_live(monkeypatch):
    state = {"packets": lambda: [], "started": False, "polled": set(), "on_poll": None}

    class FakeCapture:
        pid = None

        def __init__(self, save_pcap=None):
            state["save"] = save_pcap

        def start(self):
            state["started"] = True

        def poll(self, pids):
            state["polled"] |= set(pids)
            if state["on_poll"]:  # runs inside the tracking loop, signal handler installed
                hook, state["on_poll"] = state["on_poll"], None
                hook()

        def stop(self, drain=0.25):
            if state["save"]:
                Path(state["save"]).write_bytes(b"pcap")
            return state["packets"]()

    monkeypatch.setattr(cli, "make_capture", lambda save_pcap=None: FakeCapture(save_pcap))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_UID", raising=False)
    return state


def test_watch_pid_follows_until_exit(target):
    p = target(0.3)
    result = watch_pid(p.pid)
    assert result.returncode is None and not result.interrupted and p.pid in result.pids


def test_attach_clean_when_target_exits(target, fake_live, capsys):
    p = target(0.4)
    fake_live["packets"] = lambda: _loopback_packets(p.pid)
    t0 = time.monotonic()
    assert main(["attach", "--pid", str(p.pid)]) == 0
    assert time.monotonic() - t0 < 5
    out = capsys.readouterr().out
    assert "CLEAN" in out and f"pid {p.pid}" in out
    assert p.pid in fake_live["polled"]  # backend saw the tree on every tick


def test_attach_leak_with_json_stdout(target, fake_live, capsys):
    p = target(0.3)
    fake_live["packets"] = lambda: _curl_packets(p.pid)
    assert main(["attach", "--pid", str(p.pid), "--json", "-"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["command"] == "attach" and report["source"] == f"pid {p.pid}"
    assert report["target_exit_code"] is None and report["saved_pcap"] is None
    assert report["target_pids"] == [p.pid] and report["verdict"] == "LEAK_DETECTED"
    assert report["schema_version"] == 1


def test_attach_ctrl_c_stops_audit_but_not_target(target, fake_live, capsys):
    p = target(30)
    fake_live["packets"] = lambda: _curl_packets(p.pid)
    fake_live["on_poll"] = lambda: os.kill(os.getpid(), signal.SIGINT)  # the user hits Ctrl+C
    t0 = time.monotonic()
    assert main(["attach", "--pid", str(p.pid), "--allow-host", "example.com"]) == 0
    assert time.monotonic() - t0 < 5
    assert "attach interrupted" in capsys.readouterr().err
    assert p.poll() is None  # the attached process keeps running


def test_attach_save_pcap_hint_and_json_file(target, fake_live, capsys, tmp_path):
    p = target(0.3)
    fake_live["packets"] = lambda: _curl_packets(p.pid)
    saved, out = tmp_path / "a.pcapng", tmp_path / "r.json"
    assert main(["attach", "--pid", str(p.pid), "--save-pcap", str(saved), "--no-loopback",
                 "--json", str(out)]) == 1
    text = capsys.readouterr().out
    assert f"replay this run: snitch inspect {saved} --pid {p.pid} --no-loopback" in text
    report = json.loads(out.read_text())
    assert report["saved_pcap"] == str(saved) and report["command"] == "attach"


def _dead_pid() -> int:
    p = subprocess.Popen(["true"])
    p.wait()
    return p.pid


@pytest.mark.parametrize("pid_arg,message", [
    ("0", "positive process id"),
    ("-3", "positive process id"),
    ("self", "snitch itself"),
    ("dead", "no such process"),
])
def test_attach_bad_pid_exits_2_before_capture(fake_live, capsys, pid_arg, message):
    pid = {"self": str(os.getpid()), "dead": str(_dead_pid())}.get(pid_arg, pid_arg)
    assert main(["attach", f"--pid={pid}"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("snitch: error:") and message in err and "Traceback" not in err
    assert not fake_live["started"]


def test_attach_bad_policy_exits_2(target, fake_live, capsys, tmp_path):
    p = target(5)
    pol = tmp_path / "p.toml"
    pol.write_text("[policy\n")
    assert main(["attach", "--pid", str(p.pid), "--policy", str(pol)]) == 2
    assert "invalid TOML" in capsys.readouterr().err and not fake_live["started"]


def test_attach_unsupported_os(target, monkeypatch, capsys):
    p = target(5)
    monkeypatch.setattr(sys, "platform", "sunos5")
    assert main(["attach", "--pid", str(p.pid)]) == 2
    assert "unsupported OS 'sunos5'" in capsys.readouterr().err


@pytest.mark.skipif(os.geteuid() == 0, reason="checks the non-root path")
def test_attach_needs_root(target, capsys):
    p = target(5)
    assert main(["attach", "--pid", str(p.pid)]) == 2
    assert f"sudo snitch attach --pid {p.pid}" in capsys.readouterr().err


def test_json_schema_is_the_same_for_run_attach_inspect(target, fake_live, monkeypatch,
                                                         capsys, tmp_path):
    p = target(0.3)
    fake_live["packets"] = lambda: _curl_packets(p.pid)
    monkeypatch.setattr(cli, "run_target", lambda cmd, **kw: TargetResult(0, {p.pid}))
    pcap = tmp_path / "c.pcap"
    pcap.write_bytes(b.pcap(b.curl_example_frames()))

    reports = {}
    for name, argv in {
        "run": ["run", "--json", "-", "--", "curl", "https://example.com"],
        "attach": ["attach", "--pid", str(p.pid), "--json", "-"],
        "inspect": ["inspect", str(pcap), "--json", "-"],
    }.items():
        assert main(argv) == 1
        reports[name] = json.loads(capsys.readouterr().out)

    top = {name: set(r) for name, r in reports.items()}
    assert top["run"] == top["attach"] == top["inspect"]
    flow_keys = {name: {frozenset(f) for f in r["flows"]} for name, r in reports.items()}
    assert flow_keys["run"] == flow_keys["attach"] == flow_keys["inspect"]
    assert reports["run"]["target_exit_code"] == 0
    assert reports["attach"]["target_exit_code"] is None
    assert reports["inspect"]["target_exit_code"] is None
    assert {r["command"] for r in reports.values()} == {"run", "attach", "inspect"}
