# snitch

Zero-egress network auditor for local AI tools, scripts and binaries on macOS.

`snitch` runs a command, captures every packet the kernel attributes to that command's
process tree (via macOS `pktap`), decodes DNS, TLS ClientHello SNI and plaintext HTTP in pure
Python, checks each flow against an allowlist, and exits non-zero if anything left the machine
that shouldn't have.

Plenty of local-first tools say "100% offline, no telemetry". `snitch` checks that claim at
the packet level, including the 10ms DNS lookups that `lsof`/`netstat` polling never sees.

## Install

Needs macOS, Python 3.13 and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/yasharth-0910/snitch.git
cd snitch
uv sync
```

The only runtime dependency is `rich`. Every packet parser is hand-written with `struct`.

## Quickstart

Packet capture needs root, so `run` goes through `sudo`. The command you audit does **not**
run as root (see [macOS notes](#macos-notes)).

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

## Flags on flows

| Flag | Meaning |
| --- | --- |
| `RAW_IP_NO_DNS` | Public IP reached with no hostname anywhere (no DNS answer, SNI or Host) |
| `DOH_DOT_EVASION` | Traffic to a known public resolver on 443/853. Host allowlists don't excuse it; an explicit `--allow-cidr` does |
| `PLAINTEXT_HTTP` | Cleartext HTTP request seen |

## Limits

- Audit only. Nothing is blocked, no TLS is decrypted, no CA is installed.
- macOS only for now. Linux (`/proc` attribution) and `snitch attach --pid` are next.
- Child processes are found by polling every 10ms. A child that starts, connects and exits
  between two polls can be missed.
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
