# snitch

Zero-egress network auditor for local AI tools, scripts and binaries on macOS and Linux.

`snitch` runs a command (or attaches to one that's already running), captures every packet
that belongs to its process tree (kernel-stamped via `pktap` on macOS, matched through `/proc`
socket tables on Linux), decodes DNS, TLS ClientHello SNI and plaintext HTTP in pure
Python, checks each flow against an allowlist, and exits non-zero if anything left the machine
that shouldn't have.

Plenty of local-first tools say "100% offline, no telemetry". `snitch` checks that claim at
the packet level, including the 10ms DNS lookups that `lsof`/`netstat` polling never sees.

## Install

Needs macOS or Linux, Python 3.13, [uv](https://docs.astral.sh/uv/) and `tcpdump`
(built into macOS; `sudo apt install tcpdump` or similar on Linux).

```bash
git clone https://github.com/yasharth-0910/snitch.git
cd snitch
uv sync
```

The only runtime dependency is `rich`. Every packet parser is hand-written with `struct`.

## Quickstart

Packet capture needs root, so `run` and `attach` go through `sudo`. The command you audit
does **not** run as root (see [macOS notes](#macos-notes)).

**Something that stays offline:**

```bash
sudo uv run snitch run -- python3 -c "print('offline ok')"
```

```text
offline ok
╭─────────────────────────────────────────────────────╮
│ CLEAN  0 flow(s), 0 packet(s), no policy violations │
│ python3 -c 'print("offline ok")'                    │
╰─────────────────────────────────────────────────────╯
```

Exit code `0`.

**Something that phones out:**

```bash
sudo uv run snitch run -- curl -s https://example.com -o /dev/null
```

```text
╭──────────────────────────────────────────────────────────────╮
│ LEAK DETECTED  3 violation(s) across 3 flow(s), 44 packet(s) │
│ curl -s https://example.com -o /dev/null                     │
╰──────────────────────────────────────────────────────────────╯
┏━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┓
┃ PID       ┃ Process           ┃ Proto ┃ Destination       ┃ Host / SNI / DNS  ┃ Verdict          ┃
┡━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━┩
│ 468,47419 │ mDNSResponder     │ udp   │ [2001:db8::53]:53 │ dns? A            │ LEAK             │
│           │ (for curl)        │       │ public            │ example.com       │ DNS lookup of    │
│           │                   │       │                   │                   │ example.com      │
│ 468,47419 │ mDNSResponder     │ udp   │ [2001:db8::53]:53 │ dns? AAAA         │ LEAK             │
│           │ (for curl)        │       │ public            │ example.com       │ DNS lookup of    │
│           │                   │       │                   │                   │ example.com      │
│ 47419     │ curl              │ tcp   │ [2606:4700:90c5:7 │ sni example.com   │ LEAK             │
│           │                   │       │ 2db:f2a6:66f:ef6b │                   │ non-allowlisted  │
│           │                   │       │ :ff98]:443        │                   │ public           │
│           │                   │       │ public            │                   │ destination      │
└───────────┴───────────────────┴───────┴───────────────────┴───────────────────┴──────────────────┘
```

Exit code `1`. That's a real capture (resolver address swapped for a documentation one).
curl never sends DNS itself: macOS hands the lookup to `mDNSResponder`, and the kernel stamps
those packets with curl as the *effective* process, so they show up as
`mDNSResponder (for curl)`. The A and AAAA lookups are separate rows.

If you run the same curl twice, the second run usually has no DNS rows. mDNSResponder answered
from its cache and nothing hit the wire.

**Allow what you expect:**

```bash
sudo uv run snitch run --allow-host example.com -- curl -s https://example.com -o /dev/null
```

Exit code `0`.

**Keep the evidence and audit it later (no sudo):**

```bash
sudo uv run snitch run --save-pcap evidence.pcapng -- curl -s https://example.com -o /dev/null
```

The table is followed by a replay hint:

```text
saved capture: evidence.pcapng
replay this run: snitch inspect evidence.pcapng --pid 47419
```

`pktap,all` records the whole machine, so the saved file also has Slack, your browser and
whatever else was talking. `--pid` scopes `inspect` back to the audited process tree
(comma-separated or repeated; a packet matches on its pid or its effective pid):

```bash
uv run snitch inspect evidence.pcapng --pid 47419
```

**Audit something that's already running:**

```bash
pgrep -f "ollama serve"        # say it prints 48210
sudo uv run snitch attach --pid 48210 --save-pcap ollama.pcapng
```

`attach` follows that pid and every child it starts (or started before you attached), until
the process exits or you press Ctrl+C. Ctrl+C ends the audit, not the process: the attached
program keeps running. Then you get the same table, replay hint and exit code as `run`.
In the JSON, `command` is `"attach"` and `target_exit_code` is `null`, since snitch doesn't own
the process and never sees its exit status.

A pid that's `0`, negative, snitch's own, or not running is exit `2` before any capture starts.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | CLEAN: no policy violations |
| `1` | LEAK DETECTED: at least one flow broke the policy |
| `2` | Error: bad arguments, bad policy file, no root, capture failure, target couldn't start |

Exit codes are the contract, so `snitch` works as a CI gate. The audited command's own exit
code is in the JSON as `target_exit_code`.

## Policy files

Flags cover quick runs: `--allow-host` (repeatable, exact or leading `*.`), `--allow-cidr`
(repeatable) and `--no-loopback`. For anything longer, write a TOML file and pass it with
`--policy`, which works on both `run` and `inspect`:

```toml
# examples/snitch.toml
[policy]
allow_loopback = true           # local model servers (ollama on 127.0.0.1:11434) are fine
allow_private_lan = false       # 10/8, 192.168/16, fd00::/8, link-local, multicast
fail_on_dns_only = true         # a DNS lookup of a non-allowlisted name is already a leak
flag_doh_evasion = true         # tag 1.1.1.1 / 8.8.8.8 / 9.9.9.9 ... on 443 or 853
flag_raw_ip_without_dns = true  # tag public IPs reached with no hostname seen

allow_hosts = ["huggingface.co", "*.huggingface.co"]
allow_cidrs = ["192.168.1.0/24"]
allow_ports = [443]             # if set, host/CIDR allowances only count on these ports
```

```bash
sudo uv run snitch run --policy examples/snitch.toml --allow-host api.github.com -- python3 agent.py
```

How flags and the file combine:

- `--allow-host` and `--allow-cidr` **add** to the file's lists.
- `--no-loopback` / `--allow-loopback` **override** `allow_loopback`.
- A missing file, broken TOML, an unknown key or a wrong type is exit `2` with a
  `snitch: error: ...` line, never a half-applied policy.

`snitch` never loads a policy file on its own, not even a `snitch.toml` in the current folder.
The thing you're auditing could ship a policy that allowlists its own leaks, so only a file
you name with `--policy` counts.

## JSON output

`--json report.json` writes a report next to the normal table. `--json -` prints **only**
JSON on stdout (no table, no hints, and the audited command's own stdout is moved to stderr),
so it pipes straight into `jq`:

```bash
sudo uv run snitch run --json - -- curl -s https://example.com -o /dev/null | jq '.verdict'
```

Top level: `verdict`, `exit_code`, `target_exit_code`, `command`, `source`, `saved_pcap`,
`target_pids`, `summary`, `policy`, `flows`. A flow, trimmed (the full one also has `src`,
`src_port`, `packets`, `bytes`, timestamps, `tls_version` and `http_method`):

```json
{
  "proto": "udp", "dst": "2001:db8::53", "dst_port": 53, "scope": "public",
  "pids": [468], "processes": ["mDNSResponder"],
  "epids": [47419], "effective_processes": ["curl"],
  "dns_queries": ["example.com"],
  "dns_lookups": [{"type": "A", "name": "example.com"}],
  "dns_names": [], "sni": null, "alpn": [], "http_host": null,
  "flags": [], "verdict": "violation", "reason": "DNS lookup of example.com"
}
```

- `dns_lookups` is every (query type, name) pair seen on that flow: `A`, `AAAA`, `HTTPS`,
  `SVCB`, `TXT`, ..., or `TYPE<n>` for anything else.
- `dns_queries` is just the unique names. It's what the policy checks, since an allowlist
  is about names, not record types.
- `dns_names` is the reverse direction: names whose DNS answers pointed at this flow's
  destination IP.

## How it works

```text
  snitch run -- cmd            snitch attach --pid N          snitch inspect file.pcap(ng)
         |                            |                                   |
         +------------+---------------+                                   |
                      |                                                   |
   capture/__init__.py  make_capture(): pick the backend for this OS      |
     macOS  macos_pktap.py  tcpdump -i pktap,all -P -U -w -               |
                            kernel stamps pid + effective pid             |
     Linux  linux_proc.py   tcpdump -i any -U -w -                        |
                            + /proc/<pid>/fd and /proc/net socket map     |
                      |                                                   |
   process.py  run_target / watch_pid: PidTree of the target,             |
               polled every 10ms (libproc on macOS, /proc on Linux)       |
                      |  raw bytes, teed to --save-pcap                   |
                      v                                                   v
   capture/pcap_reader.py  pcap + pcapng (incl. Apple process blocks) -> RawPacket
                      |
                      v
   parsers/  link -> ip -> transport -> dns | tls | http       pure struct, never raise
                      |
                      v
   flows.py  packets -> client/server flows, TCP reassembly, passive DNS cache,
             select_flows(): keep flows whose pid or effective pid is in the tree
                      |
                      v
   policy.py  allowlists + RAW_IP_NO_DNS / DOH_DOT_EVASION / PLAINTEXT_HTTP
                      |
                      v
   report.py  rich table | JSON (--json FILE or -)   ->   exit 0 / 1 / 2
```

Everything below the capture box is plain Python on bytes: no Scapy, no dpkt, no tshark.
On macOS the pids travel inside the saved pcapng, so `inspect --pid` gives the same verdict
as the live run that saved it.

## macOS notes

**Why sudo.** `pktap` is the only macOS capture interface where the kernel stamps every packet
with the process that sent or received it. That needs root. `snitch` runs
`tcpdump -i pktap,all -k NP -P -U -w -` and parses the pcapng stream itself: Apple Process
Information Blocks give pid and name, and each packet points at one for its pid (option
`0x8001`) and its effective pid (`0x8003`).

**The target doesn't run as root.** Under `sudo`, `snitch` starts the audited command as the
user in `SUDO_UID`/`SUDO_GID`, with that user's groups and `HOME`, `USER` and `LOGNAME`
restored. tcpdump runs in its own session, so Ctrl+C goes to the target and the capture keeps
going until `snitch` has drained the last packets (Ctrl+C twice kills the target). The
`--save-pcap` and `--json` files are chowned back to you.

**Why mDNSResponder shows up as the target.** On macOS, apps don't send their own DNS. They ask
`mDNSResponder`, which sends the query. The kernel stamps the replies with
`pid = mDNSResponder, epid = the app`, and the outgoing queries carry no process info at all.
`snitch` keeps a flow if any packet's pid **or** effective pid is in the target's tree, so
your app's lookups are counted while other apps' lookups are not. Every DNS answer in the
capture (even other apps') still feeds a passive name-to-IP cache, so a connection whose
lookup happened elsewhere or was cached doesn't get a false `RAW_IP_NO_DNS`.

**If uv leaves root-owned files** in `.venv` after a `sudo uv run`, fix it with
`sudo chown -R $(whoami) .venv`.

## Linux notes

Linux packets carry no process info, so `snitch` builds the link itself. tcpdump captures on
`any` (`DLT_LINUX_SLL`/`SLL2`), and on every 10ms tick of the process tracker `snitch`:

1. walks the target tree through `/proc/<pid>/task/*/children`,
2. reads each process's `socket:[inode]` links in `/proc/<pid>/fd` and its name from
   `/proc/<pid>/comm`,
3. looks those inodes up in `/proc/net/{tcp,tcp6,udp,udp6}` (little-endian hex addresses,
   hex ports) and remembers which `(proto, local ip:port, remote ip:port)` belonged to which pid.

After the capture, each packet is matched on the full tuple in either direction, falling back
to `(proto, local port)` for unconnected UDP sockets, which is how a resolver library's DNS
`sendto()` gets attributed. Sockets are remembered after they close, so a lookup that lasted
a few milliseconds still counts.

The pid matching lives in memory only. A Linux `--save-pcap` file is plain
`tcpdump -i any` output, so the replay hint leaves out `--pid` and says so, and
`snitch inspect --pid` on a capture with no process info at all exits `2` instead of
filtering everything away into a false CLEAN.

With systemd-resolved, the target's DNS goes to `127.0.0.53` and shows up as a loopback flow
carrying the query names, so `fail_on_dns_only` still catches it. Run it with `sudo`: reading
other users' `/proc/<pid>/fd` and capturing on `any` both need root.

## Flags on flows

| Flag | Meaning |
| --- | --- |
| `RAW_IP_NO_DNS` | Public IP reached with no hostname anywhere (no DNS answer, SNI or Host) |
| `DOH_DOT_EVASION` | Traffic to a known public resolver on 443/853. Host allowlists don't excuse it; an explicit `--allow-cidr` does |
| `PLAINTEXT_HTTP` | Cleartext HTTP request seen |

## Limits

- Audit only. Nothing is blocked, no TLS is decrypted, no CA is installed.
- macOS and Linux only. Windows isn't supported.
- Child processes are found by polling every 10ms. A child that starts, connects and exits
  between two polls can be missed. On Linux the same goes for a socket opened and closed
  between two polls.
- On Linux, attribution assumes the target shares snitch's network namespace (containers
  need snitch inside them) and a little-endian kernel (x86, arm64).
- Encrypted ClientHello (ECH) hides SNI, and DoH inside an app looks like any other HTTPS. The
  DoH flag only knows the big public resolver IPs.
- QUIC/HTTP3 payloads aren't decoded. The flow still shows up, judged by IP and DNS.

## Development

```bash
uv run pytest -m "not live"
uv run ruff check src tests
sudo SNITCH_LIVE=1 uv run pytest -m live
```

The offline suite needs no root. It builds packets byte by byte and also checks that every
parser survives truncated and mutated input without raising.
