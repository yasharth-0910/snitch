# CLAUDE.md — snitch (Zero-Egress Network Auditor)

## Project Overview
`snitch` is a cross-platform (macOS + Linux) CLI tool that audits whether a local binary, AI workflow, or script leaks outbound network traffic. It spawns a target command (`snitch run`), attaches to an existing process (`snitch attach`), or analyzes a capture offline (`snitch inspect`), parses raw wire bytes in pure Python (`struct`), extracts DNS queries and TLS ClientHello SNI hostnames, evaluates flows against a policy allowlist, and returns deterministic CI exit codes.

## Non-Negotiable Architecture Rules
1. **Python 3.13 + `uv` only.** Run all commands through `uv run`. Only runtime dependency allowed is `rich`. Dev dependencies: `pytest`, `ruff`.
2. **Zero packet-parsing libraries.** Do NOT use Scapy, dpkt, PyShark, or shell out to `tshark` for decoding. Every decoder in `src/snitch/parsers/` and `src/snitch/capture/pcap_reader.py` MUST be pure Python using `struct` on `bytes`/`memoryview`.
3. **Pure, crash-proof parsers:**
   - Functions in `src/snitch/parsers/` take raw `bytes`/`memoryview` and return typed frozen dataclasses or `None`.
   - Zero OS calls, zero file I/O, zero network calls inside `parsers/`.
   - Malformed, truncated, or looping packets (e.g., cyclic DNS `0xC0` compression pointers) MUST return `None` or partial safe results cleanly—never raise `struct.error`, `IndexError`, or `RecursionError`.
4. **macOS PID attribution MUST come from kernel pktap metadata:**
   - Capture via `tcpdump -i pktap,all -k NP -U -w -` (streaming stdout).
   - Support BOTH pcapng (with Apple Process Information Blocks and EPB custom process options) AND classic pcap `DLT_PKTAP` (link-type 149).
   - During M2, verify the exact binary format emitted by the local macOS `tcpdump` binary rather than guessing offsets.
   - Do NOT fall back to `lsof` polling as the primary macOS attribution path.
5. **Privilege discipline (`snitch run`):**
   - Capture requires elevated privileges (`sudo`), so `snitch run` MUST drop privileges to `SUDO_UID`/`SUDO_GID` (when present) before exec'ing the target child command. Never run the audited user command as root unnecessarily.
   - Start capture and confirm it is ready BEFORE launching the target command, and wait a short drain window (~250ms) after the target exits before terminating capture so final packets are not truncated.
6. **Public Exit Code Contract:**
   - `0`: Clean — zero policy violations.
   - `1`: Violation — one or more non-allowlisted outbound events detected.
   - `2`: Error — CLI usage error, invalid TOML policy, missing privileges, or capture tool failure.
7. **Deterministic Process Filtering:**
   - Track the target root PID and all descendant child PIDs (handling short-lived subprocesses like `curl` or Python helper workers).
   - Ignore `snitch`'s own PID and its `tcpdump` child PID.

## Module Responsibilities
- `src/snitch/models.py`: Dataclasses for `RawPacket`, `LinkFrame`, `IPPacket`, `TransportSegment`, `DNSMessage`, `TLSClientHello`, `HTTPRequestMeta`, `FlowEvent`, `Violation`, `Policy`, `AuditReport`.
- `src/snitch/capture/pcap_reader.py`: Streaming & file reader supporting:
  - Classic pcap (magic `0xa1b2c3d4`, `0xd4c3b2a1`, nanosecond `0xa1b23c4d`, `0x4d3cb2a1`).
  - pcapng (Section Header Block `0x0A0D0D0A`, Interface Description Block `0x00000001`, Enhanced Packet Block `0x00000006`, Simple Packet Block `0x00000003`, Apple Process Information Block `0x80000001`, and EPB options for proc/eproc index).
- `src/snitch/parsers/link.py`: Decode `DLT_PKTAP` (149), `DLT_EN10MB` (1, incl. 802.1Q VLAN tag `0x8100`), `DLT_NULL` (0), `DLT_RAW` (12 & 101), `DLT_LINUX_SLL` (113), `DLT_LINUX_SLL2` (276).
- `src/snitch/parsers/ip.py`: IPv4 (variable IHL, protocol, src/dst) and IPv6 (40B header, next-header skipping for basic extension headers). Classify destination scope: `loopback`, `link_local`, `private`, `multicast`, `public`.
- `src/snitch/parsers/transport.py`: TCP (ports, flags bitmask, data offset, payload slice) and UDP (ports, length, payload slice).
- `src/snitch/parsers/dns.py`: RFC 1035 parser supporting query/response flag, questions (`QNAME`, `QTYPE`), and A/AAAA answer IP extraction for DNS-to-IP correlation. Must guard against cyclic compression pointers (max jump count).
- `src/snitch/parsers/tls.py`: Parse TLS Record (`0x16`) -> Handshake ClientHello (`0x01`) on any TCP port. Extract `sni` (extension `0x0000`), `alpn` (extension `0x0010`), and TLS version.
- `src/snitch/parsers/http.py`: Lightweight plaintext HTTP request line (`GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS`, `PATCH`, `CONNECT`) + `Host` header parser.
- `src/snitch/policy.py`: Load defaults + optional `snitch.toml` + CLI overrides. Evaluate each `FlowEvent` and attach evasion tags (`RAW_IP_NO_DNS`, `DOH_DOT_EVASION`, `PLAINTEXT_HTTP`).
- `src/snitch/report.py`: Render concise Rich summary banner (`CLEAN` vs `LEAK DETECTED`), flow/violation table (PID, Process, Proto, Destination IP:Port, Host/SNI/DNS, Verdict/Flags), and clean `--json` schema.

## Verification Commands
- Offline tests (must pass without sudo): `uv run pytest -m "not live"`
- Live capture tests (macOS/Linux with sudo): `sudo SNITCH_LIVE=1 uv run pytest -m live`
- Linting & formatting check: `uv run ruff check src tests`

## Strict Milestone Order (Build One Milestone per Prompt)
- **M1:** Project config (`pyproject.toml`), `models.py`, `pcap_reader.py`, all `parsers/`, `policy.py`, `report.py`, `snitch inspect <pcap>`, and full offline unit test suite.
- **M2:** `process.py` (PID tree + privilege drop), `capture/base.py`, `capture/macos_pktap.py`, `snitch run`, `--save-pcap`, and live verification on macOS (`python3 -c "print(1)"` -> exit 0; `curl -s https://example.com` -> exit 1 with DNS + SNI `example.com`).
- **M3:** `capture/linux_proc.py`, `snitch attach --pid`, `examples/shiori-policy.toml`, edge-case hardening (child subprocess spawning, IPv6, DoH/raw-IP flags), and `--json` schema tests.
- **M4:** Polish `README.md` (problem statement, architecture diagram, CLI examples, real sanitized audit output, design trade-offs), verify clean git history, and ensure zero ruff/pytest warnings.
