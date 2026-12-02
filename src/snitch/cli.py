"""snitch CLI: run | attach | inspect. Exit codes: 0 clean, 1 leak, 2 error."""

from __future__ import annotations

import argparse
import os
import shlex
import sys
from collections.abc import Callable

from snitch import __version__
from snitch.capture import make_capture
from snitch.capture.base import CaptureBackend, CaptureError
from snitch.capture.pcap_reader import PcapError, read_packets
from snitch.flows import build_flows, select_flows
from snitch.models import AuditReport, FlowEvent, Policy
from snitch.policy import PolicyError, build_policy, evaluate
from snitch.process import TargetResult, give_to_invoking_user, pid_alive, run_target, watch_pid
from snitch.report import render, to_json, write_json

EXIT_CLEAN, EXIT_LEAK, EXIT_ERROR = 0, 1, 2


def _policy_args() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--policy", metavar="FILE",
                   help="TOML policy file (never auto-loaded: only used when passed)")
    lo = p.add_mutually_exclusive_group()
    lo.add_argument("--no-loopback", dest="allow_loopback", action="store_false", default=None,
                    help="treat loopback traffic as a violation")
    lo.add_argument("--allow-loopback", dest="allow_loopback", action="store_true",
                    help="allow loopback traffic (default)")
    p.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                   help="allow a hostname; leading '*.' wildcard ok (repeatable)")
    p.add_argument("--allow-cidr", action="append", default=[], metavar="CIDR",
                   help="allow a network (repeatable)")
    p.add_argument("--json", metavar="FILE",
                   help="write a JSON report to FILE, or '-' for JSON-only stdout")
    return p


def _pid_list(text: str) -> list[int]:
    try:
        pids = [int(p) for p in text.split(",") if p.strip()]
    except ValueError:
        raise argparse.ArgumentTypeError(f"bad pid list {text!r}") from None
    if not pids or any(p < 0 for p in pids):
        raise argparse.ArgumentTypeError(f"bad pid list {text!r}")
    return pids


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="snitch", description=__doc__)
    parser.add_argument("--version", action="version", version=f"snitch {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    common = _policy_args()

    run = sub.add_parser("run", parents=[common], help="spawn a command and audit its egress")
    run.add_argument("--save-pcap", metavar="FILE")
    run.add_argument("cmd", nargs=argparse.REMAINDER, help="-- command to run")

    attach = sub.add_parser("attach", parents=[common],
                            help="audit a running process tree until it exits or Ctrl+C")
    attach.add_argument("--pid", type=int, required=True, help="root pid to follow")
    attach.add_argument("--save-pcap", metavar="FILE")

    inspect = sub.add_parser("inspect", parents=[common], help="audit a saved pcap/pcapng")
    inspect.add_argument("file")
    inspect.add_argument("--pid", type=_pid_list, action="append", default=[],
                         help="only audit flows from these pids/effective pids "
                              "(comma-separated, repeatable)")
    return parser


def _error(msg: str) -> int:
    print(f"snitch: error: {msg}", file=sys.stderr)
    return EXIT_ERROR


def _replay_hint(args: argparse.Namespace, pids: list[int], pids_in_file: bool = True) -> str:
    """snitch inspect command that reproduces this run's verdict from the saved capture."""
    cmd = ["snitch", "inspect", args.save_pcap]
    if pids and pids_in_file:
        cmd += ["--pid", ",".join(map(str, pids))]
    if args.policy:
        cmd += ["--policy", args.policy]
    if args.allow_loopback is False:
        cmd.append("--no-loopback")
    for host in args.allow_host:
        cmd += ["--allow-host", host]
    for cidr in args.allow_cidr:
        cmd += ["--allow-cidr", cidr]
    hint = f"saved capture: {args.save_pcap}\nreplay this run: {shlex.join(cmd)}"
    if not pids_in_file:
        hint += ("\n(this capture has no per-process info, so the replay shows every app's "
                 "traffic, not just the target's)")
    return hint


def _finish(command: str, source: str, policy: Policy, flows: list[FlowEvent],
            args: argparse.Namespace, target_exit_code: int | None = None,
            target_pids: list[int] | None = None, pids_in_file: bool = True) -> int:
    json_path = args.json
    saved = getattr(args, "save_pcap", None)
    packets = sum(f.packets for f in flows)
    report = AuditReport(command, source, policy, packets, flows, evaluate(flows, policy),
                         target_exit_code, saved, sorted(target_pids or []))
    if json_path == "-":  # stdout is JSON and nothing else
        sys.stdout.write(to_json(report))
        return report.exit_code
    render(report)
    if saved:
        print(_replay_hint(args, report.target_pids, pids_in_file))
    if json_path:
        try:
            write_json(report, json_path)
            give_to_invoking_user(json_path)
        except OSError as e:
            return _error(f"cannot write {json_path}: {e.strerror}")
    return report.exit_code


def _policy(args: argparse.Namespace) -> Policy:
    return build_policy(args.policy, args.allow_host, args.allow_cidr, args.allow_loopback)


def cmd_inspect(args: argparse.Namespace) -> int:
    try:
        policy = _policy(args)
        with open(args.file, "rb") as fh:
            flows, _ = build_flows(read_packets(fh))
    except (PolicyError, PcapError) as e:
        return _error(str(e))
    except OSError as e:
        return _error(f"{args.file}: {e.strerror}")
    pids = {p for group in args.pid for p in group}
    if pids and flows and not any(f.pids or f.epids for f in flows):
        # Filtering would drop everything and print a false CLEAN.
        return _error(f"{args.file} has no per-process info (only macOS pktap captures "
                      "do), so --pid can't filter it; run without --pid to audit all traffic")
    if pids:
        flows = select_flows(flows, pids)
    return _finish("inspect", args.file, policy, flows, args, target_pids=sorted(pids))


def _live(args: argparse.Namespace, command: str, source: str, sudo_hint: str, what: str,
          track: Callable[[CaptureBackend], TargetResult]) -> int:
    """Shared by run and attach: policy, capture, track the tree, drain, report."""
    try:
        policy = _policy(args)
        capture = make_capture(args.save_pcap)
    except (PolicyError, CaptureError) as e:
        return _error(str(e))
    if os.geteuid() != 0:
        return _error(f"packet capture needs root: sudo {sudo_hint}")
    try:
        capture.start()
    except CaptureError as e:
        return _error(str(e))

    result, problem, packets = None, None, []
    try:
        result = track(capture)
    except (OSError, ValueError) as e:
        detail = e.strerror if isinstance(e, OSError) and e.strerror else e
        problem = f"cannot {what}: {detail}"
    finally:
        try:
            packets = capture.stop()
        except CaptureError as e:
            problem = problem or str(e)
        if args.save_pcap:
            give_to_invoking_user(args.save_pcap)
    if problem or result is None:
        return _error(problem or f"could not {what}")

    flows, _ = build_flows(packets)
    flows = select_flows(flows, result.pids)
    if result.interrupted:
        print(f"snitch: {command} interrupted, reporting what was captured", file=sys.stderr)
    return _finish(command, source, policy, flows, args, result.returncode, sorted(result.pids),
                   getattr(capture, "SAVES_PROCESS_INFO", True))


def cmd_run(args: argparse.Namespace) -> int:
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        return _error("nothing to run: snitch run [options] -- <command> [args...]")
    # With --json -, the target's own output must not land in our JSON stdout.
    stdout = 2 if args.json == "-" else None
    return _live(args, "run", shlex.join(cmd), "snitch run -- " + shlex.join(cmd),
                 f"run {cmd[0]}",
                 lambda cap: run_target(cmd, exclude={cap.pid}, stdout=stdout, on_poll=cap.poll))


def cmd_attach(args: argparse.Namespace) -> int:
    pid = args.pid
    if pid <= 0:
        return _error(f"--pid must be a positive process id, got {pid}")
    if pid == os.getpid():
        return _error("refusing to attach to snitch itself")
    if not pid_alive(pid):
        return _error(f"no such process: {pid}")
    return _live(args, "attach", f"pid {pid}", f"snitch attach --pid {pid}", f"attach to {pid}",
                 lambda cap: watch_pid(pid, exclude={cap.pid}, on_poll=cap.poll))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "inspect":
        return cmd_inspect(args)
    if args.command == "run":
        return cmd_run(args)
    return cmd_attach(args)


if __name__ == "__main__":
    sys.exit(main())
