# Nex

Nex is an Nmap XML companion CLI (built to pair cleanly with [NmapView](https://nmapview.github.io/)) for lossless multi-scan merging, XML diffing over time, quick terminal inspection, URL/socket/TLS target extraction, and scan splitting across IPv4, IPv6, TCP, UDP, and SCTP.

> **Full multi-zone lab walkthrough (all flags & real outputs):** see **[EXAMPLES.md](EXAMPLES.md)**.

## Installation

### Pre-built static binaries (no Go required)
Download the latest `linux`, `darwin`, or `windows` (`x86_64` / `arm64`) archive from [GitHub Releases](https://github.com/dreizehnutters/nex/releases/latest):

```bash
# Example: Linux x86_64
curl -sSL https://github.com/dreizehnutters/nex/releases/latest/download/nex_Linux_x86_64.tar.gz | tar -xz nex
chmod +x nex && sudo mv nex /usr/local/bin/
```

### Install with `go install` (Go 1.23+)
```bash
go install github.com/dreizehnutters/nex@latest
```

### Or build from source
```bash
git clone https://github.com/dreizehnutters/nex.git
cd nex
go build -o nex .
```

---

## Core Workflow with NmapView

A typical multi-pass assessment produces separate Nmap XML files (fast TCP discovery with `-n`, targeted `-sV -sC` scans, UDP scans, IPv6 scans, and retests weeks later):

1. **Merge all scans into one lossless XML** with `nex merge` (combining all ports, hostnames, MAC/vendor info, service versions, CPEs, and NSE scripts without losing older detail to newer bare scans).
2. **Triage in the terminal** with `nex view`, `nex urls`, and `nex tls`, or open the merged XML in [NmapView](https://nmapview.github.io/).
3. **Track remediation & drift over time** with `nex diff`, emitting valid NmapView-compatible XML files for regressions, improvements, or changes.

---

## Commands

### `nex merge` — Maximum-Information XML Merge

Accepts individual XML files, globs, directories (recursively finding `*.xml`), and `stdin` (`-`). Handles legacy `iso-8859-1` / `latin1` / `windows-1252` Nmap XML encodings.

**Merge semantics:**
- **Maximize information**: If one scan only found `445/tcp open` and another scanned `445/tcp` with `-sV -sC`, the merged output always keeps the richer state, service/version/CPE, and the union of deduplicated NSE scripts — regardless of scan order or which scan was newer.
- **Newer wins on parity**: When two scans have equal richness for a service, state, or script ID, the newer scan wins.
- **Hostnames & metadata**: Merging a `-n` (no-DNS) scan with a hostname scan annotates the IP with all discovered `user` / `PTR` hostnames.
- **IPv4 / IPv6 & TCP / UDP / SCTP**: IPv4 and IPv6 hosts are canonicalized and kept as separate `<host>` records; protocols are keyed independently with multiple `<scaninfo>` blocks and recomputed `<runstats>`.

```bash
nex merge dmz.xml it.xml ipv6.xml -o merged.xml
nex merge ./scans/ --up --open --no-tcpwrapped --include-cidr 10.10.0.0/16 -o clean.xml
nex merge ./scans/ --open -q -o - | xsltproc NmapView.xsl - > report.html
```

See [EXAMPLES.md](EXAMPLES.md#1-lossless-merging--slicing-nex-merge) for CIDR, IPv6, service, script, and hostname slicing examples.

---

### `nex diff` — XML Diffing Over Time (for NmapView)

Compares a baseline scan set against a current scan set (each side can be a file, glob, or directory, and is merged first) and emits a valid Nmap XML file annotated with `nex-diff` and `nex-diff-summary` NSE scripts (`[ADDED]`, `[IMPROVED]`, `[CHANGED]`).

| `--mode` | What is emitted | Best used for |
| :--- | :--- | :--- |
| `all` *(default)* | Newly open ports (`[ADDED]`), remediated ports (`[IMPROVED]`, marked `closed`), and changed services/scripts (`[CHANGED]`) | Single combined delta view in NmapView |
| `removed` | Only remediated hosts & previously open ports that are now closed/absent (kept `state="open" reason="remediated"` so NmapView renders them in **Open Services**) | Highlighting improvements/fixes over time |
| `added` | Only newly discovered hosts and newly opened ports | Triaging regressions / new attack surface |
| `changed` | Only open ports whose state, service/version/CPE, or NSE scripts changed | Auditing upgrades (e.g., `OpenSSH 8.2p1 -> 9.6p1`) and config drift |

By default, `nex diff` restricts comparison to protocols present in both scans' `<scaninfo>`, ignores volatile timestamp scripts (`clock-skew`, `ssl-date`, `smb2-time`), and only diffs NSE scripts that ran on both sides (override with `--all-protocols` or `--strict-scripts`).

```bash
nex diff baseline.xml retest.xml --out-dir ./deltas/
nex diff baseline.xml retest.xml --mode removed -o improvements.xml
nex diff baseline.xml retest.xml --ports-only --exit-code -o diff.xml
```

See [EXAMPLES.md](EXAMPLES.md#4-retest-diffing-over-time-nex-diff) for multi-file `--from`/`--to` and strict diff examples.

---

### `nex view` — Terminal Tables, Port Summaries & Socket Slicing

Inspect one or more XML files/directories directly in the terminal. `nex view` prints a table by default, while `--ips`, `--sockets`, and `--hostnames` emit newline-separated output for piping. `open|filtered` UDP ports are hidden by default (pass `--include-filtered` to include them).

```bash
nex view ./scans/ --open --no-tcpwrapped
```

```text
┌──────────────┬───────────────────┬───────────────┬────────┐
│ IP           │ HOSTNAMES         │ TCP           │ UDP    │
├──────────────┼───────────────────┼───────────────┼────────┤
│ 10.246.50.3  │ dns01.corp.local  │ 53,80         │ 53     │
│ 10.246.50.4  │ app01.corp.local  │ 22,80,443     │ 161    │
│ 2001:db8::10 │ web6.corp.local   │ 443,8080      │        │
└──────────────┴───────────────────┴───────────────┴────────┘
Open TCP ports: 22,53,80,443,8080
Open UDP ports: 53,161
```

Common slices (`--sockets` defaults to `hostname:port` with `ip:port` fallback; add `--ips` for forced `ip:port`, `--no-ports` to omit `:port`; see [EXAMPLES.md](EXAMPLES.md#2-terminal-triage--target-slicing-nex-view) for all flags & outputs):

```bash
nex view merged.xml --open --by-port --tcp
nex view merged.xml --tcp -p 389,445,5000,5432,6379,11211
nex view merged.xml --sockets ssh -o ssh-sockets.txt
nex view merged.xml --sockets ssh --ips
nex view merged.xml --sockets "asdm" --match-output
nex view merged.xml --sockets ftp --ips --no-ports -o ftp-hosts.txt
nxc ftp ftp-hosts.txt -u anonymous -p ''
```

---

### `nex urls` — Extract Service URLs

Extracts strictly `open` TCP service URLs with bracketed IPv6 literals and PTR hostnames:

```bash
nex urls merged.xml -p http --private | httpx -title -status-code
```

---

### `nex tls` — Extract TLS & STARTTLS Targets (`testssl.sh --file`)

Extracts direct TLS (`host:port`) and STARTTLS (`--starttls <proto> host:port`) endpoints in the batch format accepted directly by `testssl.sh --file` and `vide.sh -el` (feeding straight into [TLSView](https://github.com/dreizehnutters/TLSView)):

```bash
nex tls merged.xml --hostnames -o tls-targets.txt
nex tls merged.xml --starttls-only
```

```text
10.0.0.5:465
--starttls smtp 10.0.0.5:25
--starttls ldap 10.0.0.5:389
--starttls postgres [2001:db8::10]:5432
```

---

### `nex split` — Split Multi-Host Scans Per Host

Splits `.xml`, `.nmap`, and `.gnmap` scan outputs (including IPv6 hosts) into flat per-host files:

```bash
nex split merged.xml --ignore-nmap --ignore-gnmap -o ./per-host/
```

---

### `nex version`

Print installed `nex` version and build metadata (`nex --version` / `nex -v`):

```bash
nex version
```

---

### Part of the Toolkit
* **Upstream:** `nmap` or [DivideAndScan](https://github.com/dreizehnutters/DivideAndScan) (multi-pass Nmap XML)
* **This tool:** Lossless Nmap XML merging, retest diffing, terminal triage, and URL/socket/TLS extraction.
* **Downstream:** [NmapView](https://github.com/dreizehnutters/NmapView) (offline HTML report) · [vide](https://github.com/dreizehnutters/vide) (automated web/TLS/SSH follow-up) · [TLSView](https://github.com/dreizehnutters/TLSView) (offline `testssl.sh` HTML report)
