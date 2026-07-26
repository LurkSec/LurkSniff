# Network Traffic Monitor

Passive educational packet monitor that observes a local NIC with scapy and prints console alerts for cleartext protocols and unusually long DNS queries.

![network-monitor --help](docs/network-monitor-cli.png)

## Features

- Live passive capture via scapy (Npc / WinPcap / libpcap)
- Auto-elevates on `watch` (Windows UAC / Linux `sudo`) so capture can open the NIC
- Cleartext protocol alerts: Telnet (23), FTP (21), HTTP banners on 80/8080/8000
- DNS length heuristics for possible tunneling / baseline drift
- Per-flow dedupe so cleartext sessions do not spam the console
- BPF filter and interface selection
- `ifaces` helper to list what scapy can see
- Console alerts only — no firewall hooks, no packet drops

## Technical Stack

- Python 3.10+
- [scapy](https://scapy.net/) for packet capture and dissection
- setuptools packaging with console entry point `network-monitor`
- pytest for unit tests (no live capture required)

## Usage

```bash
cd LurkSec-Network-Monitor
pip install -e .
```

If `network-monitor` is not found after install, add your Python `Scripts` directory to `PATH`, or use:

```bash
python -m network_monitor --help
```

### Capture permissions

`network-monitor watch` requests elevation automatically:

| OS | What happens |
|----|----------------|
| Windows | UAC prompt via `ShellExecute runas` (needs [Npc](https://npcap.com/)) |
| Linux / macOS | Re-launches with `sudo -E` |

Use `--no-elevate` only for dry tests where you do not need a live capture handle.

```bash
network-monitor ifaces
network-monitor watch
network-monitor watch -i eth0
network-monitor watch -f "tcp port 80 or tcp port 23 or udp port 53"
network-monitor watch --dns-warn 50 --dns-high 90
network-monitor watch -c 200
```

Defaults: filter `tcp or udp port 53`, DNS warn at 64 characters, high at 100.

| Command | Description |
|---------|-------------|
| `watch` | Capture and print anomaly alerts |
| `ifaces` | List capture interfaces |

| Option | Default | Purpose |
|--------|---------|---------|
| `-i, --iface` | OS/scapy default | Capture interface |
| `-f, --filter` | `tcp or udp port 53` | BPF capture filter |
| `-c, --count` | `0` (forever) | Stop after N packets |
| `--dns-warn N` | `64` | Soft alert on long qnames |
| `--dns-high N` | `100` | Raise severity / tunneling suspect |
| `--no-dedupe` | off | Alert on every cleartext packet |
| `--no-elevate` | off | Skip UAC/sudo relaunch |

| Alert | Meaning |
|-------|---------|
| `CLEARTEXT_TELNET` | Traffic involving TCP/23 or Telnet IAC bytes |
| `CLEARTEXT_FTP` | FTP control on TCP/21 |
| `CLEARTEXT_HTTP` | HTTP request/response banner in the clear |
| `DNS_LONG_QUERY` | Query name longer than `--dns-warn` |
| `DNS_TUNNEL_SUSPECT` | Very long name and/or deep label tree |

These are heuristics for learning, not an IDS verdict. Busy CDNs, DNSSEC, and some resolvers can produce long names too — use them to explore your own baseline.

## Educational Context

Built for homelab and classroom packet analysis: practice identifying cleartext protocols and DNS anomalies on networks you own or have permission to monitor. It is a teaching aid for traffic inspection, not a production intrusion detection system.

## Safety

- Read-only capture path: scapy `sniff(..., store=False)` with alert callbacks only
- No ARP spoofing, no packet injection, no firewall changes
- Keep capture scoped to a lab VLAN / homelab NIC you control
- Do not point this at networks you are not authorized to monitor

## Layout

```text
LurkSec-Network-Monitor/
├── docs/network-monitor-cli.png
├── network_monitor/
│   ├── cli.py       # argument parsing
│   ├── detector.py  # cleartext + DNS heuristics
│   ├── elevate.py   # admin/root relaunch for capture
│   └── capture.py   # scapy capture loop
├── tests/
├── LICENSE
├── README.md
├── pyproject.toml
└── requirements.txt
```

## License

MIT — see [LICENSE](LICENSE).
