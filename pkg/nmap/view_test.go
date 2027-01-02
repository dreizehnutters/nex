package nmap

import (
	"slices"
	"strings"
	"testing"
)

func TestView_GetURLs_IPv6BracketingAndNoMAC(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up" reason="nd-response"/>
    <address addr="2001:db8::10" addrtype="ipv6"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Acme"/>
    <hostnames>
      <hostname name="web6.example.internal" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open" reason="syn-ack"/>
        <service name="http" tunnel="ssl"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	run, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	v := NewNmapView(run)
	urls := v.GetURLs("http", ViewOptions(0))

	for _, u := range urls {
		if strings.Contains(strings.ToUpper(u), "AA:BB:CC") {
			t.Fatalf("MAC address leaked into URLs: %s", u)
		}
	}

	expected := []string{
		"https://[2001:db8::10]",
		"https://[2001:db8::10]:8080",
		"https://web6.example.internal",
		"https://web6.example.internal:8080",
	}
	for _, want := range expected {
		if !slices.Contains(urls, want) {
			t.Fatalf("missing expected URL %q in %+v", want, urls)
		}
	}
}

func TestView_GetURLs_SkipsUDPAndOpenFiltered(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up" reason="udp-response"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="udp" portid="80"><state state="open|filtered"/><service name="http"/></port>
      <port protocol="udp" portid="443"><state state="open"/><service name="https"/></port>
      <port protocol="tcp" portid="8080"><state state="open|filtered"/><service name="http"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
    </ports>
  </host>
</nmaprun>`

	run, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := NewNmapView(run)
	urls := v.GetURLs("", ViewOptions(0))
	if len(urls) != 1 || urls[0] != "http://10.0.0.5" {
		t.Fatalf("expected only strictly open TCP URL http://10.0.0.5, got %+v", urls)
	}
}

func TestView_IncludePortsWithOpenFilter(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
      <port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port>
    </ports>
  </host>
</nmaprun>`

	run, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := NewNmapView(run)
	v.SetIncludePorts([]int{443})
	hosts := v.GetHostsWithOptions(ViewOpenPorts)
	if len(hosts) != 0 {
		t.Fatalf("expected 0 hosts when port 443 is closed under ViewOpenPorts, got %d", len(hosts))
	}
}

func TestFormatOpenPortsSummary(t *testing.T) {
	tcpSet := map[int]struct{}{443: {}, 22: {}, 80: {}}
	udpSet := map[int]struct{}{161: {}, 53: {}}
	otherSet := map[string]struct{}{"sctp/80": {}}

	got := formatOpenPortsSummary(tcpSet, udpSet, otherSet)
	want := "Open TCP ports: 22,80,443\nOpen UDP ports: 53,161\nOpen Other ports: sctp/80"
	if got != want {
		t.Fatalf("unexpected open ports summary:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestView_GetOpenPortsStringAndPortSummaries(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
      <port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="10.0.0.2" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
      <port protocol="tcp" portid="9999"><state state="open"/><service name="tcpwrapped"/></port>
    </ports>
  </host>
</nmaprun>`

	run, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	v := NewNmapView(run)
	// Mixed TCP + UDP uses Nmap T:/U: format.
	if got := v.GetOpenPortsString(IgnoreTCPWrapped); got != "T:80,443,U:53" {
		t.Fatalf("expected T:80,443,U:53, got %q", got)
	}

	// Single protocol filter returns plain comma-separated list.
	v.SetProtocols([]string{"tcp"})
	if got := v.GetOpenPortsString(IgnoreTCPWrapped); got != "80,443" {
		t.Fatalf("expected 80,443 for --tcp, got %q", got)
	}

	// Port summaries (--by-port) groups 443/tcp across both hosts as https.
	v.SetProtocols(nil)
	summaries := v.GetPortSummaries(IgnoreTCPWrapped)
	if len(summaries) != 3 {
		t.Fatalf("expected 3 port summaries (80/tcp, 443/tcp, 53/udp), got %d: %+v", len(summaries), summaries)
	}
	found443 := false
	for _, s := range summaries {
		if s.Port == 443 && s.Protocol == "tcp" {
			found443 = true
			if len(s.Hosts) != 2 {
				t.Fatalf("expected 2 hosts on 443/tcp, got %d", len(s.Hosts))
			}
			if len(s.Services) != 1 || s.Services[0] != "https" {
				t.Fatalf("expected service [https] on 443/tcp, got %+v", s.Services)
			}
		}
	}
	if !found443 {
		t.Fatalf("443/tcp missing from port summaries: %+v", summaries)
	}
}

func TestView_GetSockets_SSLSMBIpv6AndClosedExclusion(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="app.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
      <port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/></port>
      <port protocol="tcp" portid="9443"><state state="open"/><service name="unknown"/><script id="ssl-cert" output="CN=test"/></port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="2001:db8::5" addrtype="ipv6"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>
    </ports>
  </host>
</nmaprun>`

	run, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := NewNmapView(run)

	// Default (--sockets ssl): prefers hostname:port when available, falls back to ip:port ([ipv6]:port).
	sslDefault := v.GetSockets([]string{"ssl"}, false, ViewOptions(0))
	wantSSLDefault := []string{"app.corp.local:8443", "app.corp.local:9443", "[2001:db8::5]:443"}
	if !slices.Equal(sslDefault, wantSSLDefault) {
		t.Fatalf("ssl default sockets mismatch:\ngot:  %v\nwant: %v", sslDefault, wantSSLDefault)
	}

	// Forced IP-only mode (--sockets ssl --ips): ignores hostnames, keeps :port.
	sslIPsOnly := v.GetSockets([]string{"ssl"}, false, ListIPs)
	wantSSLIPs := []string{"10.0.0.10:8443", "10.0.0.10:9443", "[2001:db8::5]:443"}
	if !slices.Equal(sslIPsOnly, wantSSLIPs) {
		t.Fatalf("ssl IP-only sockets mismatch:\ngot:  %v\nwant: %v", sslIPsOnly, wantSSLIPs)
	}

	// Combining --ips and --hostnames emits both IP:port and hostname:port (useful for SNI + IP coverage).
	sslBoth := v.GetSockets([]string{"ssl"}, true, ListIPs)
	wantSSLBoth := []string{"app.corp.local:8443", "app.corp.local:9443", "10.0.0.10:8443", "10.0.0.10:9443", "[2001:db8::5]:443"}
	if !slices.Equal(sslBoth, wantSSLBoth) {
		t.Fatalf("ssl both sockets mismatch:\ngot:  %v\nwant: %v", sslBoth, wantSSLBoth)
	}

	// Hostname-only mode (--sockets ssl --hostnames): emits only hosts with hostnames.
	sslHostsOnly := v.GetSockets([]string{"ssl"}, true, ViewOptions(0))
	wantSSLHosts := []string{"app.corp.local:8443", "app.corp.local:9443"}
	if !slices.Equal(sslHostsOnly, wantSSLHosts) {
		t.Fatalf("ssl hostname-only sockets mismatch:\ngot:  %v\nwant: %v", sslHostsOnly, wantSSLHosts)
	}

	// SSH must NOT include the closed port 22 on 10.0.0.10.
	sshSockets := v.GetSockets([]string{"ssh"}, false, ViewOptions(0))
	wantSSH := []string{"[2001:db8::5]:22"}
	if !slices.Equal(sshSockets, wantSSH) {
		t.Fatalf("ssh sockets mismatch:\ngot:  %v\nwant: %v", sshSockets, wantSSH)
	}

	// SMB alias matches microsoft-ds (defaults to hostname:port, --ips forces ip:port).
	smbSockets := v.GetSockets([]string{"smb"}, false, ViewOptions(0))
	wantSMB := []string{"app.corp.local:445"}
	if !slices.Equal(smbSockets, wantSMB) {
		t.Fatalf("smb sockets mismatch:\ngot:  %v\nwant: %v", smbSockets, wantSMB)
	}
	smbIPs := v.GetSockets([]string{"smb"}, false, ListIPs)
	wantSMBIPs := []string{"10.0.0.10:445"}
	if !slices.Equal(smbIPs, wantSMBIPs) {
		t.Fatalf("smb IP sockets mismatch:\ngot:  %v\nwant: %v", smbIPs, wantSMBIPs)
	}

	// Wildcard "*" returns all strictly open sockets (hostname:port with ip:port fallback).
	allSockets := v.GetSockets([]string{"*"}, false, ViewOptions(0))
	if len(allSockets) != 5 {
		t.Fatalf("expected 5 open sockets for '*', got %d: %v", len(allSockets), allSockets)
	}
}

func TestViewIncludeFiltered(t *testing.T) {
	xmlData := `<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      <port protocol="udp" portid="161"><state state="open"/><service name="snmp"/></port>
      <port protocol="udp" portid="162"><state state="open|filtered"/><service name="snmptrap"/></port>
    </ports>
  </host>
</nmaprun>`

	run, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := NewNmapView(run)

	// Default view excludes open|filtered UDP 162.
	defaultPorts := v.GetOpenPortsString(ViewOptions(0))
	if defaultPorts != "T:80,U:161" {
		t.Fatalf("default ports = %q, want %q", defaultPorts, "T:80,U:161")
	}
	defaultSummary := v.GetPortSummaries(ViewOptions(0))
	if len(defaultSummary) != 2 {
		t.Fatalf("default summaries = %d, want 2 (excluding open|filtered 162)", len(defaultSummary))
	}

	// With IncludeFiltered, open|filtered UDP 162 is included.
	withFilteredPorts := v.GetOpenPortsString(IncludeFiltered)
	if withFilteredPorts != "T:80,U:161,162" {
		t.Fatalf("filtered ports = %q, want %q", withFilteredPorts, "T:80,U:161,162")
	}
	withFilteredSummary := v.GetPortSummaries(IncludeFiltered)
	if len(withFilteredSummary) != 3 {
		t.Fatalf("filtered summaries = %d, want 3", len(withFilteredSummary))
	}
}

func TestGetSocketsMatchScriptOutput(t *testing.T) {
	xmlData := `<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="3000">
        <state state="open"/>
        <service name="http" product="nginx"/>
        <script id="http-title" output="Grafana Dashboard"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx"/>
        <script id="http-title" output="Welcome"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	run, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := NewNmapView(run)

	// Without MatchScriptOutput, script output text is not matched.
	without := v.GetSockets([]string{"grafana"}, false, ViewOptions(0))
	if len(without) != 0 {
		t.Fatalf("without MatchScriptOutput = %v, want empty", without)
	}

	// With MatchScriptOutput, script output text matches port 3000 only.
	with := v.GetSockets([]string{"grafana"}, false, MatchScriptOutput)
	if len(with) != 1 || with[0] != "10.0.0.10:3000" {
		t.Fatalf("with MatchScriptOutput = %v, want [10.0.0.10:3000]", with)
	}
}

func TestGetSocketsNoPortsAndForcedIPs(t *testing.T) {
	xmlData := `<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="ftp01.internal" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/></port>
      <port protocol="tcp" portid="2121"><state state="open"/><service name="ftp"/></port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="fd00:111:221::13" addrtype="ipv6"/>
    <ports>
      <port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/></port>
    </ports>
  </host>
</nmaprun>`

	run, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := NewNmapView(run)

	// Default --sockets ftp --no-ports: hostname when available, fallback to bare IP.
	gotDefaultNoPorts := v.GetSockets([]string{"ftp"}, false, NoPorts)
	wantDefaultNoPorts := []string{"ftp01.internal", "fd00:111:221::13"}
	if !slices.Equal(gotDefaultNoPorts, wantDefaultNoPorts) {
		t.Fatalf("GetSockets(ftp, NoPorts) = %v, want %v", gotDefaultNoPorts, wantDefaultNoPorts)
	}

	// Forced IP-only sockets (--sockets ftp --ips): ip:port / [ipv6]:port.
	gotIPsWithPorts := v.GetSockets([]string{"ftp"}, false, ListIPs)
	wantIPsWithPorts := []string{"10.0.0.5:21", "10.0.0.5:2121", "[fd00:111:221::13]:21"}
	if !slices.Equal(gotIPsWithPorts, wantIPsWithPorts) {
		t.Fatalf("GetSockets(ftp, ListIPs) = %v, want %v", gotIPsWithPorts, wantIPsWithPorts)
	}

	// Forced bare IPs (--sockets ftp --ips --no-ports): deduplicated unbracketed IPs for nxc/nmap -iL.
	gotBareIPs := v.GetSockets([]string{"ftp"}, false, ListIPs|NoPorts)
	wantBareIPs := []string{"10.0.0.5", "fd00:111:221::13"}
	if !slices.Equal(gotBareIPs, wantBareIPs) {
		t.Fatalf("GetSockets(ftp, ListIPs|NoPorts) = %v, want %v", gotBareIPs, wantBareIPs)
	}
}
