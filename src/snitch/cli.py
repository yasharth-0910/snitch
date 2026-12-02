"""snitch CLI: run | attach | inspect. Exit codes: 0 clean, 1 leak, 2 error."""

from __future__ import annotations

import argparse
import sys

from snitch import __version__
from snitch.capture.pcap_reader import PcapError, read_packets
from snitch.flows import build_flows
from snitch.models import AuditReport
from snitch.policy import PolicyError, build_policy, evaluate
from snitch.report import render, write_json

EXIT_CLEAN, EXIT_LEAK, EXIT_ERROR = 0, 1, 2


def _policy_args() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--policy", metavar="FILE", help="snitch.toml policy file")
    lo = p.add_mutually_exclusive_group()
    lo.add_argument("--no-loopback", dest="allow_loopback", action="store_false", default=None,
                    help="treat loopback traffic as a violation")
    lo.add_argument("--allow-loopback", dest="allow_loopback", action="store_true",
                    help="allow loopback traffic (default)")
    p.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                   help="allow a hostname; leading '*.' wildcard ok (repeatable)")
    p.add_argument("--allow-cidr", action="append", default=[], metavar="CIDR",
                   help="allow a network (repeatable)")
    p.add_argument("--json", metavar="FILE", help="also write a JSON report here")
    return p


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="snitch", description=__doc__)
    parser.add_argument("--version", action="version", version=f"snitch {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    common = _policy_args()

    run = sub.add_parser("run", parents=[common], help="spawn a command and audit its egress")
    run.add_argument("--save-pcap", metavar="FILE")
    run.add_argument("cmd", nargs=argparse.REMAINDER, help="-- command to run")

    attach = sub.add_parser("attach", parents=[common], help="audit a running process tree")
    attach.add_argument("--pid", type=int, required=True)

    inspect = sub.add_parser("inspect", parents=[common], help="audit a saved pcap/pcapng")
    inspect.add_argument("file")
    return parser


def _error(msg: str) -> int:
    print(f"snitch: error: {msg}", file=sys.stderr)
    return EXIT_ERROR


def cmd_inspect(args: argparse.Namespace) -> int:
    try:
        policy = build_policy(args.policy, args.allow_host, args.allow_cidr, args.allow_loopback)
        with open(args.file, "rb") as fh:
            flows, packets = build_flows(read_packets(fh))
    except (PolicyError, PcapError) as e:
        return _error(str(e))
    except OSError as e:
        return _error(f"{args.file}: {e.strerror}")

    report = AuditReport("inspect", args.file, policy, packets, flows, evaluate(flows, policy))
    render(report)
    if args.json:
        try:
            write_json(report, args.json)
        except OSError as e:
            return _error(f"cannot write {args.json}: {e.strerror}")
    return report.exit_code


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "inspect":
        return cmd_inspect(args)
    milestone = "M2" if args.command == "run" else "M3"
    return _error(f"'snitch {args.command}' is not implemented yet (lands in {milestone})")


if __name__ == "__main__":
    sys.exit(main())
