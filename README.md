# Nex

Nex is an Nmap XML companion CLI (built to pair cleanly with [NmapView](https://nmapview.github.io/)) for lossless multi-scan merging, XML diffing over time, quick terminal inspection, URL extraction, and scan splitting across IPv4, IPv6, TCP, UDP, and SCTP.

## Installation

### Pre-built static binaries (no Go required)
Download the latest `linux`, `darwin`, or `windows` (`x86_64` / `arm64`) archive from [GitHub Releases](https://github.com/dreizehnutters/nex/releases/latest):

```bash
# Example: Linux x86_64
curl -sSL https://github.com/dreizehnutters/nex/releases/latest/download/nex_Linux_x86_64.tar.gz | tar -xz nex
chmod +x nex && sudo mv nex /usr/local/bin/
```

### Install directly with `go install` (Go 1.23+)
```bash
go install github.com/dreizehnutters/nex@latest
```

### Or build from source
```bash
git clone https://github.com/dreizehnutters/nex.git
cd nex

# Build a local binary in the repo directory
go build -o nex .

# Or install into your $PATH ($GOPATH/bin/nex)
go install .
```

*(If `nex` isn't found after `go install`, make sure `$(go env GOPATH)/bin` is on your `PATH`.)*

---

## Core Workflow with NmapView

A typical multi-pass assessment produces many separate Nmap XML files (fast TCP discovery with `-n`, targeted `-sV -sC` script scans, UDP scans, IPv6 scans, hostname scans, and retest scans weeks later).

1. **Merge all scans into one lossless XML** with `nex merge` (combining all ports, hostnames, MAC/vendor info, service versions, CPEs, and NSE scripts without losing older detail to newer bare scans).
2. **Open the merged XML in [NmapView](https://nmapview.github.io/)** for interactive triage, charts, and reporting.
3. **Track remediation & drift over time** with `nex diff`, emitting valid NmapView-compatible XML files for regressions, improvements, or changes.

---

## Commands & Examples

### `nex merge` — Maximum-Information XML Merge

Accepts individual XML files, globs, and directories (walked recursively for `*.xml`), deduplicating input paths automatically. Also handles legacy `iso-8859-1` / `latin1` / `windows-1252` Nmap XML encodings.

**Merge semantics:**
- **Maximize information**: If one scan only found `445/tcp open` and another scanned `445/tcp` with `-sV -sC`, the merged output always keeps the richer state, service/version/CPE, and the union of deduplicated NSE scripts — regardless of scan order or which scan was newer.
- **Newer wins on parity**: When two scans have equal richness for a service, state, or script ID, the newer scan wins.
- **Hostnames & metadata**: Merging a `-n` (no-DNS) scan with a hostname scan annotates the IP with all discovered `user` / `PTR` hostnames.
- **IPv4 / IPv6 & TCP / UDP / SCTP**: IPv4 and IPv6 hosts are canonicalized and kept as separate `<host>` records so per-family exposure is never conflated; protocols are keyed independently with multiple `<scaninfo>` blocks and recomputed `<runstats>`.

```bash
# Merge an entire scan directory (recursively finds *.xml)
nex merge ./scans/ -o merged.xml

# Merge specific files and globs, printing stats to stderr
nex merge fast-tcp/*.xml targeted-smb.xml udp-top200.xml -o full.xml
```

Example stderr stats output (including per-file host counts and duplicate-entry collapsing):
```text
Merged 3/3 files -> 177 hosts (177 up | 170 IPv4, 7 IPv6; 67 duplicate entries merged), 861 open ports (839 TCP, 22 UDP), 1772 scripts (1717 port, 55 host)
  - fast-tcp/all.xml: 243 hosts (176 unique IPs, 243 up)
  - targeted-smb.xml: 12 hosts (12 up)
  - udp-top200.xml: 15 hosts (15 up)
```

**Filtering before loading into NmapView:**
```bash
# Only up hosts with open ports, dropping tcpwrapped noise
nex merge ./scans/ --up --open --no-tcpwrapped -o clean.xml

# Slice to a specific subnet, IP family, or protocol
nex merge ./scans/ --ipv4 --tcp --include-cidr 10.10.0.0/16 --exclude-cidr 10.10.0.1 -o corp-tcp.xml
nex merge ./scans/ --ipv6 --udp -o ipv6-udp.xml
nex merge ./scans/ --sctp -o sctp.xml

# Slice by service name, NSE script ID, or hostname glob (supports * and ? wildcards)
nex merge ./scans/ --open --service "http*,https" -o web-only.xml
nex merge ./scans/ --script "smb-*,ssl-cert" -o smb-tls.xml
nex merge ./scans/ --include-host "*.corp.local" --exclude-host "*.cloudfront.net" -o internal.xml

# Filter by port numbers, read from stdin (-), or stream merged XML to stdout (-o -)
nex merge ./scans/ --open --include-ports 22,80,443,445 -o high-value.xml
nmap -oX - -p 80,443 10.10.0.0/24 | nex merge - existing.xml -o merged.xml
nex merge ./scans/ --open -q -o - | xsltproc NmapView.xsl - > report.html
```

---

### `nex diff` — XML Diffing Over Time (for NmapView)

Compares a baseline scan set against a current scan set (each side can be a file, glob, or directory, and is merged first) and emits a valid Nmap XML file annotated with `nex-diff` and `nex-diff-summary` NSE scripts (`[ADDED]`, `[IMPROVED]`, `[CHANGED]`).

| `--mode` | What is emitted | Best used for |
| :--- | :--- | :--- |
| `all` *(default)* | Newly open ports (`[ADDED]`), remediated ports (`[IMPROVED]`, marked `closed`), and changed services/scripts (`[CHANGED]`) | Single combined delta view in NmapView |
| `removed` | Only remediated hosts & previously open ports that are now closed/absent (kept `state="open" reason="remediated"` so NmapView renders them in **Open Services**) | Highlighting improvements/fixes over time |
| `added` | Only newly discovered hosts and newly opened ports | Triaging regressions / new attack surface |
| `changed` | Only open ports whose state, service/version/CPE, or NSE scripts changed | Auditing upgrades (e.g., `OpenSSH 8.2p1 -> 9.6p1`) and config drift |

```bash
# Full delta XML between two scan directories
nex diff ./scans-jan/ ./scans-feb/ -o diff.xml

# Improvements only (drop straight into NmapView to show what got closed/fixed)
nex diff ./scans-jan/ ./scans-feb/ --mode removed -o improvements.xml

# Regressions only (newly exposed hosts & ports)
nex diff ./scans-jan/ ./scans-feb/ --mode added -o regressions.xml

# Emit all.xml, added.xml, removed.xml, and changed.xml in a single pass
nex diff ./scans-jan/ ./scans-feb/ --out-dir ./deltas/

# Multi-file baseline & current sides, ignoring volatile scripts
nex diff \
  --from old-tcp.xml,old-udp.xml \
  --to new-tcp.xml,new-udp.xml \
  --ignore-scripts clock-skew,ssl-date \
  -o diff.xml

# Only diff hosts/ports/services (skip NSE script diffs) and exit 2 on changes (CI-friendly)
nex diff ./baseline/ ./current/ --no-script-diff --exit-code -o diff.xml

# Diff a quick TCP-only retest against a deep TCP+UDP+NSE baseline (smart defaults handle common protocols & volatile/asymmetric scripts automatically)
nex diff ./baseline-full/ ./retest-tcp/ -o clean-diff.xml

# Force strict script diffing or include protocols only scanned on one side
nex diff ./baseline-full/ ./retest-tcp/ --all-protocols --strict-scripts -o full-diff.xml
```

*(By default, `nex diff` restricts to protocols present in both scans' `<scaninfo>`, ignores volatile timestamp scripts `clock-skew`/`ssl-date`/`smb2-time`, and only diffs NSE scripts that ran on both sides. Pass `--all-protocols` or `--strict-scripts` to override.)*

Example stderr diff stats:
```text
Diff [all]: hosts (+1 added, -1 improved, ~3 changed) | ports (+4 opened, -6 remediated, ~2 changed)
```

---

### `nex view` — Quick Terminal Table, Lists & JSON

Inspect one or more XML files/directories directly in your terminal. In table mode, `nex view` also prints a deduplicated, comma-separated summary of all open ports by protocol at the bottom (ready to paste into follow-up `nmap -p ...` commands).

```bash
# View only hosts with open ports, hiding tcpwrapped ports
nex view ./scans/ --open --no-tcpwrapped
```

Example output:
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

More `view` examples:
```bash
# Group by open port/service (PORT | PROTO | SERVICE | COUNT | HOSTS)
nex view ./scans/ --open --by-port
nex view ./scans/ --open --by-port --sort-by "Port;asc"

# Scriptable comma-separated port list for follow-up nmap scans
nmap -sV -sC -p "$(nex view fast.xml --ports-only --tcp)" -iL <(nex view fast.xml --open --ips)

# Extract host:port sockets by service/script pattern (for testssl.sh, sslyze, ssh-audit, netexec, etc.)
nex view ./scans/ --sockets ssl -o ssl-services.txt
nex view ./scans/ --sockets ssl --hostnames          # also emits hostname:port for SNI
nex view ./scans/ --sockets ssh,ftp --tcp --private
nex view ./scans/ --sockets grafana --match-output   # also search inside NSE script output text
nex view ./scans/ --sockets "*"                      # all strictly open sockets (IPv6 bracketed)

# Pipe directly from nmap or nex diff via stdin (-)
nmap -oX - -F 10.246.50.0/24 | nex view - --open --by-port
nex diff ./scans-jan/ ./scans-feb/ -q -o - | nex view - --open

# Sort by IP ascending or Hostnames descending
nex view ./scans/ --open --sort-by "IP;asc"
nex view ./scans/ --open --sort-by "Hostnames;dsc"

# Filter by protocol, ports, or private/public IPs (open|filtered UDP ports are hidden by default)
nex view ./scans/ --open --tcp -p 80,443,8080 --private
nex view ./scans/ --open --exclude-ports 22 --exclude 10.246.50.1
nex view ./scans/ --open --udp --include-filtered    # include rate-limited open|filtered UDP ports

# Extract clean newline-separated target lists or JSON for scripting
nex view ./scans/ --open --ips > live-ips.txt
nex view ./scans/ --open --hostnames > live-hostnames.txt
nex view ./scans/ --open --json | jq '.[].addresses[0].addr'
```

---

### `nex urls` — Extract Service URLs

Extracts URLs from strictly `open` TCP services (skipping MAC addresses, UDP/filtered noise, and CDN IPs, and properly bracketing IPv6 literals like `https://[2001:db8::10]:8080`).

```bash
# Extract all open TCP service URLs
nex urls ./scans/

# Extract only HTTP/HTTPS URLs (ready to pipe into httpx / nuclei / gowitness)
nex urls ./scans/ -p http | httpx -title -status-code

# Only private HTTP/HTTPS endpoints, excluding port 80
nex urls ./scans/ -p http --private --exclude-ports 80
```

Example output:
```text
http://10.246.50.100
https://10.246.50.101
https://[2001:db8::10]:8080
https://web6.corp.local:8080
```

---

### `nex tls` — Extract TLS & STARTTLS Targets (`testssl.sh --file`)

Extracts strictly `open` TCP direct-TLS (`host:port`) and STARTTLS (`--starttls <proto> host:port`) targets in the batch format accepted directly by `testssl.sh --file` (feeding straight into TLSView). Properly classifies STARTTLS services (`smtp`/`submission`, `pop3`, `imap`, `ftp`, `ldap`, `postgres`, `mysql`, `xmpp`, `nntp`, `lmtp`, `sieve`) even when Nmap's `ssl-cert` / `ssl-enum-ciphers` scripts ran over STARTTLS, while emitting implicit TLS (`tunnel="ssl"`, `https`, `smtps`, `imaps`, `ldaps`, etc.) as plain `host:port` with bracketed IPv6.

```bash
# Generate a testssl.sh batch file and scan into JSON for TLSView
nex tls ./scans/ -o tls-targets.txt
testssl.sh --file tls-targets.txt --jsonfile-pretty tls.json

# Include hostname:port entries for SNI-sensitive endpoints, or filter to STARTTLS / direct TLS
nex tls ./scans/ --hostnames --private
nex tls ./scans/ --starttls-only
nex tls ./scans/ --no-starttls
```

Example output:
```text
10.0.0.5:465
10.0.0.5:636
--starttls smtp 10.0.0.5:25
--starttls pop3 10.0.0.5:110
--starttls imap 10.0.0.5:143
--starttls ldap 10.0.0.5:389
--starttls postgres 10.0.0.5:5432
[2001:db8::10]:8443
```

---

### `nex split` — Split Multi-Host Scans Per Host

Splits `.xml`, `.nmap`, and `.gnmap` scan outputs (including IPv6 hosts) into per-host files. Accepts either a positional file/prefix argument or the legacy `-p/--path` flag, and supports `-o/--out-dir` to write flat `<ip>.xml` files directly into a target directory:

```bash
# Split directly into an output directory (writes ./per-host/10.0.0.1.xml, ./per-host/2001-db8--1.xml, ...)
nex split ./scans/internal-tcp.xml -o ./per-host/

# Split with a custom filename suffix (-n -> ./per-host/10.0.0.1-tcp.xml)
nex split ./scans/internal-tcp -o ./per-host/ -n tcp

# Legacy ./hosts/<ip>/recon/<name>.xml layout
nex split -p ./scans/internal-udp -n nmap-udp --ignore-nmap --ignore-gnmap
```

---

### `nex version`

Print the installed `nex` version and VCS/build metadata (same as `nex --version` / `nex -v`):

```bash
nex version
```

---

### Part of the Toolkit
* **Upstream:** `nmap` or [DivideAndScan](https://github.com/dreizehnutters/DivideAndScan) (multi-pass Nmap XML)
* **This tool:** Lossless Nmap XML merging, retest diffing, terminal triage, and URL/socket extraction.
* **Downstream:** [NmapView](https://github.com/dreizehnutters/NmapView) (offline HTML report) · [vide](https://github.com/dreizehnutters/vide) (automated web/TLS/SSH follow-up)
