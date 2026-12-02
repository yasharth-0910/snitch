"""M3 part 2: --policy on run/inspect, no auto-load, clean errors, replay hint, --json -."""

import json
import os
import re
import sys
from pathlib import Path

import pytest

import snitch.capture.macos_pktap as pktap
import snitch.cli as cli
from snitch.cli import main
from snitch.models import RawPacket
from snitch.policy import build_policy
from snitch.process import TargetResult
from tests.fixtures import builders as b

ROOT = Path(__file__).resolve().parent.parent
CURL, SERVER = 4242, 4243


def _packets() -> list[RawPacket]:
    """curl's DNS + TLS to example.com (pid 4242), a local server on loopback (pid 4243),
    and some unrelated app (pid 999)."""
    out = [RawPacket(ts, 1, data, pid=CURL, comm="curl") for ts, data in b.curl_example_frames()]
    out += [RawPacket(ts, 1, data, pid=SERVER, comm="ollama") for ts, data in b.loopback_frames()]
    other = b.ether(b.ipv4(b.LOCAL, "142.250.1.1", 6, b.tcp(51111, 443, flags=b.SYN)))
    out.append(RawPacket(3000.0, 1, other, pid=999, comm="Slack"))
    return out


@pytest.fixture
def capture_pcap(tmp_path):
    path = tmp_path / "cap.pcap"
    path.write_bytes(b.pcap(b.curl_example_frames() + b.loopback_frames()))
    return path


@pytest.fixture
def fake_run(monkeypatch):
    """Make `snitch run` work offline: pretend to be root on macOS, fake tcpdump + target."""
    calls = {}

    class FakeCapture:
        pid = 777

        def __init__(self, save_pcap=None):
            calls["save_pcap"] = save_pcap

        def start(self):
            calls["started"] = True

        def poll(self, pids):
            calls["polled"] = set(pids)

        def stop(self, drain=0.25):
            if calls["save_pcap"]:
                Path(calls["save_pcap"]).write_bytes(b"saved")
            return _packets()

    def fake_target(cmd, exclude=(), stdout=None, **kw):
        calls["stdout"] = stdout
        if stdout is None:
            print("target says hi")  # the audited command's own output
        return TargetResult(0, {CURL, SERVER})

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.setattr(pktap, "PktapCapture", FakeCapture)
    monkeypatch.setattr(cli, "run_target", fake_target)
    return calls


def _policy_file(tmp_path, body: str, name: str = "p.toml") -> str:
    path = tmp_path / name
    path.write_text(body)
    return str(path)


RUN = ["run", "--", "curl", "-s", "https://example.com"]


# --- loading + merging ----------------------------------------------------------------------

def test_inspect_with_policy_file(tmp_path, capture_pcap):
    pol = _policy_file(tmp_path, '[policy]\nallow_hosts = ["example.com"]\n')
    assert main(["inspect", str(capture_pcap)]) == 1
    assert main(["inspect", str(capture_pcap), "--policy", pol]) == 0


def test_run_with_policy_file(tmp_path, fake_run):
    pol = _policy_file(tmp_path, '[policy]\nallow_hosts = ["example.com"]\n')
    assert main(RUN) == 1
    assert main(["run", "--policy", pol, *RUN[1:]]) == 0


def test_cli_lists_add_to_file_and_booleans_override(tmp_path, capture_pcap):
    pol = _policy_file(tmp_path, '[policy]\nallow_loopback = true\nallow_hosts = ["x.org"]\n')
    out = tmp_path / "r.json"
    args = ["inspect", str(capture_pcap), "--policy", pol, "--allow-host", "example.com"]
    assert main([*args, "--json", str(out)]) == 0
    assert json.loads(out.read_text())["policy"]["allow_hosts"] == ["x.org", "example.com"]
    assert main([*args, "--no-loopback"]) == 1  # CLI beats allow_loopback = true
    pol_off = _policy_file(tmp_path, '[policy]\nallow_loopback = false\n', "off.toml")
    assert main(["inspect", str(capture_pcap), "--policy", pol_off,
                 "--allow-host", "example.com", "--allow-loopback"]) == 0


def test_run_policy_merges_too(tmp_path, fake_run):
    pol = _policy_file(tmp_path, '[policy]\nallow_hosts = ["x.org"]\n')
    assert main(["run", "--policy", pol, "--allow-host", "example.com", *RUN[1:]]) == 0
    assert main(["run", "--policy", pol, "--allow-host", "example.com", "--no-loopback",
                 *RUN[1:]]) == 1


def test_shipped_example_and_readme_policy_are_valid(tmp_path):
    shipped = build_policy(ROOT / "examples" / "snitch.toml")
    assert shipped.allow_loopback and shipped.allow_hosts == ()  # allowlists commented out
    readme = (ROOT / "README.md").read_text()
    snippet = re.search(r"```toml\n(.*?)```", readme, re.S).group(1)
    p = build_policy(_policy_file(tmp_path, snippet))  # full validation, not just TOML syntax
    assert p.allow_hosts == ("huggingface.co", "*.huggingface.co")
    assert p.allow_cidrs == ("192.168.1.0/24",) and p.allow_ports == (443,)


def test_never_auto_loads_policy_from_cwd(tmp_path, capture_pcap, monkeypatch):
    allow_all = '[policy]\nallow_hosts = ["*.com", "example.com"]\nallow_private_lan = true\n'
    for name in ("snitch.toml", ".snitch.toml"):
        (tmp_path / name).write_text(allow_all)
    monkeypatch.chdir(tmp_path)
    assert main(["inspect", str(capture_pcap)]) == 1  # the repo's own policy is ignored


# --- clean failures -------------------------------------------------------------------------

BAD_POLICIES = {
    "missing": None,
    "syntax": "[policy\nallow_loopback = true\n",
    "unknown_key": "[policy]\nallow_hostz = []\n",
    "stray_table": '[policy]\nallow_hosts = []\n[polcy]\nallow_hosts = ["*.com"]\n',
    "wrong_type": '[policy]\nallow_loopback = "yes"\n',
}


@pytest.mark.parametrize("case", BAD_POLICIES)
@pytest.mark.parametrize("command", ["inspect", "run"])
def test_bad_policy_exits_2_without_traceback(tmp_path, capsys, capture_pcap, fake_run,
                                              case, command):
    body = BAD_POLICIES[case]
    pol = str(tmp_path / "nope.toml") if body is None else _policy_file(tmp_path, body)
    if command == "inspect":
        argv = ["inspect", str(capture_pcap), "--policy", pol]
    else:
        argv = ["run", "--policy", pol, *RUN[1:]]
    assert main(argv) == 2
    err = capsys.readouterr().err
    assert err.startswith("snitch: error:") and "Traceback" not in err
    assert "started" not in fake_run  # policy is checked before any capture starts


# --- replay hint + JSON stdout --------------------------------------------------------------

def test_save_pcap_prints_scoped_replay_hint(tmp_path, capsys, fake_run):
    saved = tmp_path / "evidence.pcapng"
    assert main(["run", "--save-pcap", str(saved), "--allow-host", "example.com", *RUN[1:]]) == 0
    out = capsys.readouterr().out
    assert f"saved capture: {saved}" in out
    assert (f"replay this run: snitch inspect {saved} --pid {CURL},{SERVER} "
            "--allow-host example.com") in out


def test_json_stdout_is_pure_json(tmp_path, capsys, fake_run):
    saved = tmp_path / "evidence.pcapng"
    assert main(["run", "--save-pcap", str(saved), "--json", "-", *RUN[1:]]) == 1
    captured = capsys.readouterr()
    report = json.loads(captured.out)  # the whole of stdout parses
    assert report["saved_pcap"] == str(saved) and report["target_pids"] == [CURL, SERVER]
    assert report["verdict"] == "LEAK_DETECTED"
    assert {f["dst"] for f in report["flows"]} == {b.RESOLVER, b.EXAMPLE_IP, "127.0.0.1"}
    assert "replay" not in captured.out and "╭" not in captured.out
    assert fake_run["stdout"] == 2  # target output sent to stderr, away from the JSON


def test_json_file_keeps_table_and_hint(tmp_path, capsys, fake_run):
    saved, out = tmp_path / "e.pcapng", tmp_path / "r.json"
    assert main(["run", "--save-pcap", str(saved), "--json", str(out), *RUN[1:]]) == 1
    text = capsys.readouterr().out
    assert "LEAK DETECTED" in text and "replay this run:" in text and "target says hi" in text
    assert json.loads(out.read_text())["target_pids"] == [CURL, SERVER]


def test_inspect_json_stdout_and_pid_lists(tmp_path, capsys):
    path = tmp_path / "mac.pcapng"
    frames = [(r.ts, r.data, 0 if r.pid == CURL else 1, None) for r in _packets()]
    path.write_bytes(b.pcapng(frames, procs=[(CURL, "curl"), (999, "Slack")]))
    assert main(["inspect", str(path), "--pid", f"{CURL},12345", "--json", "-"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["target_pids"] == [CURL, 12345] and report["saved_pcap"] is None
    assert all(f["processes"] == ["curl"] for f in report["flows"])


def test_bad_pid_list_is_usage_error(capture_pcap):
    with pytest.raises(SystemExit) as e:
        main(["inspect", str(capture_pcap), "--pid", "12,abc"])
    assert e.value.code == 2
