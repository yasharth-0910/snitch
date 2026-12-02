"""Policy loading (TOML + CLI) and flow evaluation."""

from __future__ import annotations

import ipaddress
import tomllib
from collections.abc import Iterable
from dataclasses import fields
from pathlib import Path

from snitch.models import FlowEvent, Policy, Violation

RAW_IP_NO_DNS = "RAW_IP_NO_DNS"
DOH_DOT_EVASION = "DOH_DOT_EVASION"
PLAINTEXT_HTTP = "PLAINTEXT_HTTP"

DOH_DOT_IPS = frozenset({
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe",
})
DOH_DOT_PORTS = frozenset({443, 853})

_FIELDS = {f.name for f in fields(Policy)}
_BOOLS = {"allow_loopback", "allow_private_lan", "fail_on_dns_only", "flag_doh_evasion",
          "flag_raw_ip_without_dns"}


class PolicyError(ValueError):
    pass


def build_policy(
    path: str | Path | None = None,
    allow_hosts: Iterable[str] = (),
    allow_cidrs: Iterable[str] = (),
    allow_loopback: bool | None = None,
) -> Policy:
    """Defaults <- TOML file <- CLI flags. List values from the CLI are appended."""
    raw: dict = {}
    if path is not None:
        try:
            with open(path, "rb") as fh:
                data = tomllib.load(fh)
        except OSError as e:
            raise PolicyError(f"cannot read policy {path}: {e.strerror}") from e
        except tomllib.TOMLDecodeError as e:
            raise PolicyError(f"invalid TOML in {path}: {e}") from e
        if "policy" in data and (extra := set(data) - {"policy"}):
            raise PolicyError(f"unknown top-level key(s) in {path}: {', '.join(sorted(extra))}")
        raw = data.get("policy", data)
        if not isinstance(raw, dict):
            raise PolicyError("[policy] must be a table")
    raw = dict(raw)
    for key in ("allow_hosts", "allow_cidrs", "allow_ports"):
        if not isinstance(raw.get(key, []), list):
            raise PolicyError(f"{key} must be a list")
    raw["allow_hosts"] = [*raw.get("allow_hosts", []), *allow_hosts]
    raw["allow_cidrs"] = [*raw.get("allow_cidrs", []), *allow_cidrs]
    if allow_loopback is not None:
        raw["allow_loopback"] = allow_loopback
    return _validate(raw)


def _validate(raw: dict) -> Policy:
    if unknown := set(raw) - _FIELDS:
        raise PolicyError(f"unknown policy key(s): {', '.join(sorted(unknown))}")
    for key in _BOOLS & set(raw):
        if not isinstance(raw[key], bool):
            raise PolicyError(f"{key} must be true or false")

    hosts = []
    for h in raw.get("allow_hosts", []):
        if not isinstance(h, str) or not h.strip():
            raise PolicyError(f"bad allow_hosts entry: {h!r}")
        h = h.strip().lower().rstrip(".")
        if "*" in h[2:] or (h.startswith("*") and not h.startswith("*.")) or h == "*.":
            raise PolicyError(f"bad wildcard {h!r}: only a leading '*.' is supported")
        hosts.append(h)

    cidrs = []
    for c in raw.get("allow_cidrs", []):
        try:
            cidrs.append(str(ipaddress.ip_network(str(c).strip(), strict=False)))
        except ValueError as e:
            raise PolicyError(f"bad CIDR {c!r}") from e

    ports = raw.get("allow_ports", [])
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int) or not 0 < p < 65536:
            raise PolicyError(f"bad port {p!r}")

    return Policy(
        **{k: raw[k] for k in _BOOLS & set(raw)},
        allow_hosts=tuple(hosts),
        allow_cidrs=tuple(cidrs),
        allow_ports=tuple(ports),
    )


def host_allowed(name: str, patterns: Iterable[str]) -> bool:
    name = name.lower().rstrip(".")
    for p in patterns:
        if p.startswith("*."):
            if name.endswith(p[1:]):
                return True
        elif name == p:
            return True
    return False


def flag_flow(flow: FlowEvent, policy: Policy) -> tuple[str, ...]:
    if flow.scope == "loopback":
        return ()
    flags = []
    if flow.http_method:
        flags.append(PLAINTEXT_HTTP)
    if policy.flag_doh_evasion and flow.dst in DOH_DOT_IPS and flow.dst_port in DOH_DOT_PORTS:
        flags.append(DOH_DOT_EVASION)
    if (
        policy.flag_raw_ip_without_dns
        and flow.scope == "public"
        and flow.proto in ("tcp", "udp")
        and not flow.dns_queries
        and not flow.resolved
    ):
        flags.append(RAW_IP_NO_DNS)
    return tuple(flags)


def violation_reason(flow: FlowEvent, policy: Policy) -> str | None:
    """None if the flow is allowed, else a short human reason. Expects flow.flags set."""
    if flow.dns_queries:
        bad = [q for q in flow.dns_queries if not host_allowed(q, policy.allow_hosts)]
        if not bad:
            return None
        if policy.fail_on_dns_only:
            return "DNS lookup of " + ", ".join(bad)

    if flow.scope == "loopback":
        return None if policy.allow_loopback else "loopback traffic (loopback not allowed)"

    port_ok = not policy.allow_ports or flow.dst_port in policy.allow_ports
    addr = ipaddress.ip_address(flow.dst)
    if port_ok and any(addr in ipaddress.ip_network(c) for c in policy.allow_cidrs):
        return None

    if flow.scope != "public":
        if policy.allow_private_lan:
            return None
        return f"{flow.scope.replace('_', '-')} destination (allow_private_lan is off)"

    if port_ok and DOH_DOT_EVASION not in flow.flags:
        named = [n for n in (flow.sni, flow.http_host) if n]
        if named and all(host_allowed(n, policy.allow_hosts) for n in named):
            return None
        if not named and any(host_allowed(n, policy.allow_hosts) for n in flow.dns_names):
            return None
    return "non-allowlisted public destination"


def evaluate(flows: Iterable[FlowEvent], policy: Policy) -> list[Violation]:
    violations = []
    for flow in flows:
        flow.flags = flag_flow(flow, policy)
        if (reason := violation_reason(flow, policy)) is not None:
            violations.append(Violation(flow, reason))
    return violations
