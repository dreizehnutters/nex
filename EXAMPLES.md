# Hands-On Examples

This walkthrough demonstrates `nex` flags end-to-end against a realistic multi-zone internal lab dataset spanning separate DMZ, internal IPv4, and dual-stack IPv6 segments (52 live hosts, 19 internal PTR hostnames, TCP + UDP, and 462 NSE scripts).

---

## 1. Lossless Merging & Slicing (`nex merge`)

### Combine separate zone & address-family scans

```bash
nex merge dmz.xml it.xml ipv6.xml -o merged.xml
```

```text
Merged 3/3 files -> 52 hosts (52 up | 43 IPv4, 9 IPv6), 1004 open ports (97 TCP, 907 UDP), 462 scripts (437 port, 25 host)
  - dmz.xml: 11 hosts (11 up)
  - it.xml: 32 hosts (32 up)
  - ipv6.xml: 9 hosts (9 up)
```

### Slice a merged XML before reporting or handoff

```bash
# Keep only up hosts with open ports, dropping tcpwrapped noise
nex merge ./scans/ --up --open --no-tcpwrapped -o clean.xml

# Isolate IPv6 exposure only
nex merge merged.xml --ipv6 --open -o ipv6-only.xml
# Merged 1/1 files -> 9 hosts (9 up | 0 IPv4, 9 IPv6), 14 open ports (14 TCP, 0 UDP), 101 scripts (101 port, 0 host)

# Isolate HTTP services inside a single subnet CIDR
nex merge merged.xml --include-cidr 10.111.220.0/24 --service "http*" -o dmz-web.xml
# Merged 1/1 files -> 8 hosts (8 up | 8 IPv4, 0 IPv6), 10 open ports (10 TCP, 0 UDP), 98 scripts (98 port, 0 host)

# Exclude a gateway or scanner IP, or slice by NSE script / hostname glob
nex merge merged.xml --ipv4 --exclude-cidr 10.111.220.254/32 -o no-gw.xml
nex merge merged.xml --script "smb-*,ssl-cert" -o smb-and-tls.xml
nex merge merged.xml --include-host "*.limen.internal" --exclude-host "fw01*" -o internal-non-fw.xml

# Filter by protocol or port list, read from stdin (-), or stream XML directly to xsltproc (-o -)
nex merge merged.xml --tcp --include-ports 22,80,443,445 -o core-tcp.xml
nmap -oX - -p 80,443 10.111.220.0/24 | nex merge - merged.xml -o updated.xml
nex merge merged.xml --open -q -o - | xsltproc NmapView.xsl - > report.html
```

---

## 2. Terminal Triage & Target Slicing (`nex view`)

### Invert from hosts to ports (`--by-port`, `--sort-by`)

Spot fleet-wide baselines vs. rare infrastructure services (SMB, MQTT, Registry) in seconds:

```bash
nex view merged.xml --open --by-port --tcp
```

```text
┌───────┬───────┬───────────────────────────────┬───────┬─────────────────────────────────────────────────────────────┐
│ PORT  │ PROTO │ SERVICE                       │ COUNT │ HOSTS                                                       │
├───────┼───────┼───────────────────────────────┼───────┼─────────────────────────────────────────────────────────────┤
│ 80    │ TCP   │ http                          │ 13    │ 10.111.220.10, 10.111.220.16, 10.111.220.17, 10.111.220.18  │
│       │       │                               │       │ 10.111.220.20, 10.111.220.22, 10.111.221.11, 10.111.221.47  │
│       │       │                               │       │ 10.111.221.51, fd00:111:220::20, fd00:111:221::47           │
│       │       │                               │       │ fd00:111:222::47, fd00:111:222::fb                          │
│ 22    │ TCP   │ ssh                           │ 11    │ 10.111.220.254, 10.111.221.24, 10.111.221.25, 10.111.221.36 │
│       │       │                               │       │ 10.111.221.40, 10.111.221.47, fd00:111:220::254             │
│       │       │                               │       │ fd00:111:221::36, fd00:111:221::47, fd00:111:222::36        │
│       │       │                               │       │ fd00:111:222::47                                            │
│ 443   │ TCP   │ https                         │ 4     │ 10.111.220.10, 10.111.220.20, 10.111.221.34                 │
│       │       │                               │       │ fd00:111:220::20                                            │
│ 8443  │ TCP   │ https                         │ 4     │ 10.111.220.254, 10.111.221.36, 10.111.221.46                │
│       │       │                               │       │ fd00:111:221::46                                            │
│ 25    │ TCP   │ smtp                          │ 3     │ 10.111.221.11, 10.111.221.46, fd00:111:221::46              │
```

Sort by port number ascending or host IP:

```bash
nex view merged.xml --open --by-port --sort-by "Port;asc"
nex view merged.xml --open --sort-by "IP;asc"
```

### Filter by specific ports (`-p`, `--exclude-ports`)

```bash
nex view merged.xml --tcp -p 389,445,5000,5432,6379,11211
```

```text
┌──────────────────┬──────────────────────────┬───────────┬─────┐
│ IP               │ HOSTNAMES                │ TCP       │ UDP │
├──────────────────┼──────────────────────────┼───────────┼─────┤
│ 10.111.220.19    │                          │ 6379      │     │
│ 10.111.221.16    │                          │ 6379      │     │
│ 10.111.221.17    │                          │ 11211     │     │
│ fd00:111:221::48 │                          │ 5000,5432 │     │
│ 10.111.221.10    │ dc01.limen.internal      │ 389,445   │     │
│ 10.111.221.48    │ reg01.limen.internal     │ 5000,5432 │     │
│ 10.111.221.13    │ storage01.limen.internal │ 445       │     │
└──────────────────┴──────────────────────────┴───────────┴─────┘
Open TCP ports: 389,445,5000,5432,6379,11211
```

### Clean UDP views vs. `--include-filtered`

By default, `nex view` hides rate-limited `open|filtered` UDP noise so only confirmed `open` UDP ports appear:

```bash
nex view merged.xml --open --udp
```

```text
┌────────────────┬─────────────────────────────┬─────┬──────┐
│ IP             │ HOSTNAMES                   │ TCP │ UDP  │
├────────────────┼─────────────────────────────┼─────┼──────┤
│ 10.111.220.21  │                             │     │ 5353 │
│ 10.111.221.15  │                             │     │ 161  │
│ 10.111.221.35  │                             │     │ 161  │
│ 10.111.221.23  │ cam-dock-01.limen.internal  │     │ 1900 │
│ 10.111.220.254 │ fw01-outside.limen.internal │     │ 161  │
│ 10.111.221.36  │ fw01.limen.internal         │     │ 161  │
│ 10.111.221.46  │ mail02.limen.internal       │     │ 123  │
│ 10.111.221.12  │ ns1.limen.internal          │     │ 53   │
│ 10.111.221.14  │ print01.limen.internal      │     │ 161  │
│ 10.111.221.13  │ storage01.limen.internal    │     │ 111  │
└────────────────┴─────────────────────────────┴─────┴──────┘
Open UDP ports: 53,111,123,161,1900,5353
```

Pass `--include-filtered` when you intentionally want to inspect `open|filtered` UDP candidates too:

```bash
nex view merged.xml --open --udp --include-filtered
```

### Extract sockets by service or NSE script output (`--sockets`, `--ips`, `--no-ports`, `--match-output`)

By default, `--sockets` prints `hostname:port` when a host has a hostname and falls back to `ip:port` (`[ipv6]:port`) otherwise. Add `--ips` to force IP-only `ip:port` sockets, `--ips --hostnames` to emit both, or `--no-ports` to strip `:port` and IPv6 brackets for tools like `nxc` or `nmap -iL`:

```bash
# Find every SSH endpoint across IPv4 and IPv6 (hostname:port with ip:port fallback; catches non-standard ports like 2222 and 7743)
nex view merged.xml --sockets ssh -o ssh-sockets.txt

# Force IP-only sockets (skipping PTR hostnames)
nex view merged.xml --sockets ssh --ips

# Search inside NSE script output text (e.g. find Cisco ASDM panels from http-title output)
nex view merged.xml --sockets "asdm" --ips --match-output
# 10.111.220.254:8443
# 10.111.221.36:8443

# Slice FTP hosts by detected service as bare IPs (IPv4 & IPv6 safe), then check anonymous access with NetExec
nex view merged.xml --sockets ftp --ips --no-ports -o ftp-hosts.txt
nxc ftp ftp-hosts.txt -u anonymous -p ''

# Pipe all open sockets or scriptable port/IP lists into follow-up tools
nex view merged.xml --sockets "*" --ips --tcp --private
nmap -sV -sC -p "$(nex view merged.xml --ports-only --tcp)" -iL <(nex view merged.xml --open --ips)
nex view merged.xml --open --json | jq '.[].addresses[0].addr'
```

---

## 3. Service URLs & TLS/STARTTLS Targets (`nex urls`, `nex tls`)

### HTTP/HTTPS URL extraction (`nex urls`)

```bash
# Ready-to-probe HTTP/HTTPS URLs (bracketed IPv6, PTR hostnames included)
nex urls merged.xml -p http
```

```text
http://10.111.220.10
http://10.111.220.14:8080
http://10.111.220.16
http://10.111.220.17
http://10.111.221.19:15672
http://[fd00:111:222::fb]
...
```

```bash
# Filter out port 80 on private IPs and pipe directly to httpx
nex urls merged.xml -p http --private --exclude-ports 80 | httpx -title -status-code
```

### TLS & STARTTLS batch lists (`nex tls`)

```bash
# Full testssl.sh --file / vide.sh -el batch list (implicit TLS + STARTTLS)
nex tls merged.xml
```

```text
10.111.220.10:443
10.111.220.20:443
10.111.220.254:8443
--starttls ldap 10.111.221.10:389
--starttls smtp 10.111.221.11:25
--starttls pop3 10.111.221.11:110
--starttls imap 10.111.221.11:143
--starttls ftp 10.111.221.13:21
10.111.221.20:5901
10.111.221.21:3389
--starttls xmpp 10.111.221.31:5222
--starttls xmpp-server 10.111.221.31:5269
10.111.221.31:5443
10.111.221.34:443
10.111.221.36:8443
--starttls smtp 10.111.221.46:25
10.111.221.46:8443
--starttls postgres 10.111.221.48:5432
[fd00:111:220::20]:443
--starttls smtp [fd00:111:221::46]:25
[fd00:111:221::46]:8443
--starttls postgres [fd00:111:221::48]:5432
```

Filter to STARTTLS only, direct TLS only, or include SNI hostnames:

```bash
nex tls merged.xml --starttls-only
nex tls merged.xml --no-starttls --hostnames -o direct-tls.txt
nex tls merged.xml | vide.sh -el
```

---

## 4. Retest Diffing Over Time (`nex diff`)

Stopping two DMZ services (`10.111.220.19:6379` Redis and `10.111.220.16:80` nginx) and running a quick TCP `-sS -sV -sC` retest against the deeper TCP+UDP baseline:

```bash
# Default smart diff: auto-restricts to common protocols and ignores volatile/asymmetric scripts
nex diff dmz.xml retest-dmz.xml --out-dir ./diff-retest
```

```text
[*] Diffing common protocol(s) only (skipping baseline-only: udp; pass --all-protocols to include)
Diff [all]: hosts (+0 added, -2 improved, ~4 changed) | ports (+0 opened, -2 remediated, ~6 changed)
Wrote all.xml, added.xml, removed.xml, changed.xml to ./diff-retest
```

```bash
# Ignore version/banner differences and focus strictly on opened/remediated ports (--ports-only)
nex diff dmz.xml retest-dmz.xml --ports-only --out-dir ./diff-ports
# [*] Diffing common protocol(s) only (skipping baseline-only: udp; pass --all-protocols to include)
# Diff [all]: hosts (+0 added, -2 improved, ~0 changed) | ports (+0 opened, -2 remediated, ~0 changed)

# Single-mode outputs, multi-file sides (--from / --to), strict overrides, and CI exit code 2
nex diff dmz.xml retest-dmz.xml --mode removed -o improvements.xml
nex diff dmz.xml retest-dmz.xml --mode added -o regressions.xml
nex diff --from dmz.xml,it.xml --to retest-dmz.xml,retest-it.xml --ignore-scripts http-date -o diff.xml
nex diff dmz.xml retest-dmz.xml --all-protocols --strict-scripts --exit-code -o strict.xml

# Pipe diff XML straight into nex view or NmapView
nex diff dmz.xml retest-dmz.xml --mode removed -q -o - | nex view - --open
xsltproc -o remediated.html NmapView.xsl ./diff-retest/removed.xml
```

---

## 5. Per-Host Splitting (`nex split`)

```bash
# Flat per-host XML files (./hosts/10.111.220.10.xml, ./hosts/fd00-111-220--20.xml, ...)
nex split merged.xml --ignore-nmap --ignore-gnmap -o ./hosts

# Add a custom suffix per scan pass (./hosts/10.111.220.10-tcp.xml)
nex split dmz.xml -o ./hosts -n tcp
```
