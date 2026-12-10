# Nex

Nex is an Nmap XML companion CLI (built to pair cleanly with [NmapView](https://nmapview.github.io/)) that merges, diffs, splits, and queries Nmap scans across IPv4, IPv6, TCP, UDP, and SCTP.

## Installation

Nex requires Go 1.23+
```bash
go install github.com/analog-substance/nex@latest
```

## Key Features

- **Maximum-Information Merge (`nex merge`)**:
  - Lossless Nmap XML output preserving multiple `<scaninfo>` blocks (TCP + UDP + SCTP), nested NSE `<script>` `<table>`/`<elem>` structures, `<cpe>` tags, `<hostscript>`, and recomputed `<runstats>`.
  - Combines partial scans to maximize information (e.g., a bare port scan of `445/tcp` + a `-sV -sC` scan of `445/tcp` always outputs the full service info and scripts regardless of scan order). On full parity, the newer scan wins.
  - Properly handles **IPv4**, **IPv6** (canonicalized and kept separate from IPv4 so per-family exposure is never lost), MAC addresses, and **TCP/UDP/SCTP/IP** protocols independently.
  - Smart inputs: accepts XML files, globs, and directories (recursively discovering `*.xml`), with merge-time filters (`--up`, `--open`, `--ipv4`, `--ipv6`, `--tcp`, `--udp`, `--include-cidr`, `--exclude-cidr`, `--include-ports`, `--exclude-ports`, `--no-tcpwrapped`) and concise merge stats on `stderr`.
- **XML Diffing (`nex diff`)**:
  - Compares a baseline scan set against a current scan set and outputs a valid, NmapView-ready Nmap XML file showing regressions (`[ADDED]`), improvements (`[IMPROVED]`), and service/script changes (`[CHANGED]`).
  - Supports `--mode all|added|removed|changed`, `--ignore-scripts`, `--no-script-diff`, `--include-closed`, and `--exit-code`.

## Usage

### Merge scans for NmapView
```bash
# Merge an entire directory of TCP/UDP/IPv4/IPv6 XML scans
nex merge ./scans/ -o merged.xml

# Merge only active hosts with open ports, excluding tcpwrapped noise
nex merge ./scans/ --up --open --no-tcpwrapped -o clean.xml

# Filter by IP family, protocol, or CIDR
nex merge ./scans/ --ipv6 --udp --include-cidr 2001:db8::/32 -o v6-udp.xml
```

### Diff scans over time (XML output for NmapView)
```bash
# Full delta XML (newly opened, remediated, and changed services/scripts)
nex diff ./scans-jan/ ./scans-feb/ -o diff.xml

# Only improvements / remediated ports (renders directly in NmapView Open Services)
nex diff ./scans-jan/ ./scans-feb/ --mode removed -o improvements.xml

# Only newly exposed hosts & ports (regressions)
nex diff ./scans-jan/ ./scans-feb/ --mode added -o regressions.xml

# Multi-file sides with volatile scripts ignored
nex diff --from old-tcp.xml,old-udp.xml --to new-tcp.xml,new-udp.xml \
  --ignore-scripts clock-skew,ssl-date -o diff.xml
```

### Other Commands
```bash
nex view ./scans/ --open
nex urls ./scans/ -p http
nex split -p scan-basename
```
