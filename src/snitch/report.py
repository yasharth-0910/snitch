"""Rich terminal verdict + JSON report."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from snitch import __version__
from snitch.models import AuditReport, FlowEvent

JSON_SCHEMA_VERSION = 1


def _dest(flow: FlowEvent) -> str:
    host = f"[{flow.dst}]" if ":" in flow.dst else flow.dst
    return f"{host}:{flow.dst_port}" if flow.dst_port else host


def _names(flow: FlowEvent) -> list[str]:
    out = []
    if flow.sni:
        out.append(f"sni {flow.sni}")
    if flow.http_host:
        out.append(f"http {flow.http_host}")
    out += [f"dns? {qtype} {name}" for qtype, name in flow.dns_lookups]
    out += [f"dns= {n}" for n in flow.dns_names if n not in (flow.sni, flow.http_host)]
    return out


def _procs(flow: FlowEvent) -> str:
    """'curl' for curl's own packets, 'mDNSResponder (for curl)' for delegated ones."""
    own = sorted(flow.comms - {"kernel_task"} - flow.ecomms)
    eff = sorted(flow.ecomms)
    if own and eff:
        return f"{','.join(own)} (for {','.join(eff)})"
    return ",".join(own or eff)


def render(report: AuditReport, console: Console | None = None) -> None:
    console = console or Console()
    reasons = {id(v.flow): v.reason for v in report.violations}
    n = len(report.violations)
    if report.clean:
        title = "[bold green]CLEAN[/]"
        body = f"{len(report.flows)} flow(s), {report.packets} packet(s), no policy violations"
    else:
        title = "[bold red]LEAK DETECTED[/]"
        body = f"{n} violation(s) across {len(report.flows)} flow(s), {report.packets} packet(s)"
    console.print(Panel(f"{title}  {body}\n[dim]{escape(report.source)}[/]", expand=False))
    if not report.flows:
        return

    table = Table(show_lines=False, header_style="bold")
    for col in ("PID", "Process", "Proto", "Destination", "Host / SNI / DNS", "Verdict"):
        table.add_column(col, no_wrap=col == "Proto", overflow="fold")
    ordered = sorted(report.flows, key=lambda f: (id(f) not in reasons, f.first_ts))
    for flow in ordered:
        reason = reasons.get(id(flow))
        verdict = "[bold red]LEAK[/]" if reason else "[green]ok[/]"
        if flow.flags:
            verdict += " [yellow]" + " ".join(flow.flags) + "[/]"
        if reason:
            verdict += f"\n[dim]{escape(reason)}[/]"
        table.add_row(
            ",".join(map(str, sorted((flow.pids | flow.epids) - {0}))) or "-",
            escape(_procs(flow)) or "-",
            flow.proto,
            escape(_dest(flow)) + f"\n[dim]{flow.scope}[/]",
            escape("\n".join(_names(flow))) or "-",
            verdict,
        )
    console.print(table)


def to_dict(report: AuditReport) -> dict:
    reasons = {id(v.flow): v.reason for v in report.violations}
    return {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool": "snitch",
        "version": __version__,
        "command": report.command,
        "source": report.source,
        "verdict": "CLEAN" if report.clean else "LEAK_DETECTED",
        "exit_code": report.exit_code,
        "target_exit_code": report.target_exit_code,
        "saved_pcap": report.saved_pcap,
        "target_pids": list(report.target_pids),
        "summary": {
            "packets": report.packets,
            "flows": len(report.flows),
            "violations": len(report.violations),
        },
        "policy": {k: list(v) if isinstance(v, tuple) else v
                   for k, v in asdict(report.policy).items()},
        "flows": [
            {
                "proto": f.proto,
                "src": f.src,
                "src_port": f.src_port,
                "dst": f.dst,
                "dst_port": f.dst_port,
                "scope": f.scope,
                "pids": sorted(f.pids),
                "processes": sorted(f.comms),
                "epids": sorted(f.epids),
                "effective_processes": sorted(f.ecomms),
                "packets": f.packets,
                "bytes": f.byte_count,
                "first_ts": f.first_ts,
                "last_ts": f.last_ts,
                "dns_queries": list(f.dns_queries),
                "dns_lookups": [{"type": t, "name": n} for t, n in f.dns_lookups],
                "dns_names": list(f.dns_names),
                "sni": f.sni,
                "alpn": list(f.alpn),
                "tls_version": f.tls_version,
                "http_method": f.http_method,
                "http_host": f.http_host,
                "flags": list(f.flags),
                "verdict": "violation" if id(f) in reasons else "allowed",
                "reason": reasons.get(id(f)),
            }
            for f in report.flows
        ],
    }


def to_json(report: AuditReport) -> str:
    return json.dumps(to_dict(report), indent=2) + "\n"


def write_json(report: AuditReport, path: str | Path) -> None:
    Path(path).write_text(to_json(report))
