"""Real captures. Opt-in: sudo SNITCH_LIVE=1 uv run pytest -m live"""

import json
import os
import subprocess
import sys

import pytest

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.environ.get("SNITCH_LIVE") != "1", reason="set SNITCH_LIVE=1"),
    pytest.mark.skipif(sys.platform != "darwin", reason="live capture is macOS-only until M3"),
    pytest.mark.skipif(os.geteuid() != 0, reason="needs sudo"),
]


def snitch(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "snitch.cli", *args], capture_output=True,
                          text=True, timeout=60)


def test_offline_python_is_clean():
    r = snitch("run", "--", sys.executable, "-c", "print('offline ok')")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "offline ok" in r.stdout


def test_target_runs_as_sudo_user():
    if not os.environ.get("SUDO_UID"):
        pytest.skip("not under sudo")
    # Print instead of writing a file: pytest's root-owned tmp dir is 0700.
    r = snitch("run", "--", sys.executable, "-c", "import os; print(f'uid={os.getuid()}')")
    assert f"uid={os.environ['SUDO_UID']}" in r.stdout, r.stdout + r.stderr


def test_curl_https_leaks_dns_and_sni(tmp_path):
    report = tmp_path / "r.json"
    r = snitch("run", "--json", str(report), "--", "curl", "-s", "https://example.com",
               "-o", "/dev/null")
    assert r.returncode == 1, r.stdout + r.stderr
    flows = json.loads(report.read_text())["flows"]
    assert any(f["sni"] == "example.com" for f in flows)
    assert all("RAW_IP_NO_DNS" not in f["flags"] for f in flows if f["sni"] == "example.com")


def test_allowlisted_curl_is_clean():
    r = snitch("run", "--allow-host", "example.com", "--", "curl", "-s", "https://example.com",
               "-o", "/dev/null")
    assert r.returncode == 0, r.stdout + r.stderr


def test_raw_ip_doh_then_offline_inspect(tmp_path):
    pcap = tmp_path / "doh.pcapng"
    report = tmp_path / "r.json"
    r = snitch("run", "--save-pcap", str(pcap), "--json", str(report), "--", "curl", "-sk",
               "https://1.1.1.1", "-o", "/dev/null")
    assert r.returncode == 1, r.stdout + r.stderr
    flags = {fl for f in json.loads(report.read_text())["flows"] for fl in f["flags"]}
    assert {"RAW_IP_NO_DNS", "DOH_DOT_EVASION"} <= flags
    pids = [str(p) for f in json.loads(report.read_text())["flows"] for p in f["pids"]]
    pid_args = [a for p in set(pids) for a in ("--pid", p)]
    assert snitch("inspect", str(pcap), *pid_args).returncode == 1


def test_attach_catches_traffic_from_running_process(tmp_path):
    import threading

    report = tmp_path / "a.json"
    script = "sleep 2; curl -s https://example.com -o /dev/null; sleep 0.5"
    target = subprocess.Popen(["sh", "-c", script])
    threading.Thread(target=target.wait, daemon=True).start()  # reap it, or it lingers
    r = snitch("attach", "--pid", str(target.pid), "--json", str(report))
    assert r.returncode == 1, r.stdout + r.stderr
    data = json.loads(report.read_text())
    assert data["command"] == "attach" and data["target_exit_code"] is None
    assert target.pid in data["target_pids"] and len(data["target_pids"]) >= 2  # sh + curl
    assert any(f["sni"] == "example.com" for f in data["flows"])
