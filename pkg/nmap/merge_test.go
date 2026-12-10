package nmap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMergeMaxInfo_PortAndScripts_BothOrders(t *testing.T) {
	bareScan := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -p 445 10.0.0.10" start="1700002000" version="7.94" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="1" services="445"/>
  <host starttime="1700002000" endtime="1700002005">
    <status state="up" reason="syn-ack" reason_ttl="128"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack" reason_ttl="128"/>
        <service name="microsoft-ds" method="table" conf="3"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	richScan := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -sC -p 445 10.0.0.10" start="1700001000" version="7.94" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="1" services="445"/>
  <host starttime="1700001000" endtime="1700001020">
    <status state="up" reason="syn-ack" reason_ttl="128"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack" reason_ttl="128"/>
        <service name="microsoft-ds" product="Samba smbd" version="4.15.13" extrainfo="workgroup: CORP" method="probed" conf="10">
          <cpe>cpe:/a:samba:samba:4.15.13</cpe>
        </service>
        <script id="smb2-security-mode" output="Message signing enabled but not required">
          <table key="3:1:1">
            <elem>Message signing enabled but not required</elem>
          </table>
        </script>
      </port>
    </ports>
  </host>
</nmaprun>`

	rBare, err := ParseRun([]byte(bareScan))
	if err != nil {
		t.Fatalf("parse bare: %v", err)
	}
	rRich, err := ParseRun([]byte(richScan))
	if err != nil {
		t.Fatalf("parse rich: %v", err)
	}

	// Test both input orders: (rich older, bare newer) AND (bare newer, rich older).
	for _, tc := range []struct {
		name string
		runs []*Run
	}{
		{"rich_then_bare", []*Run{rRich, rBare}},
		{"bare_then_rich", []*Run{rBare, rRich}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			merged, _, err := MergeRuns(tc.runs)
			if err != nil {
				t.Fatalf("merge failed: %v", err)
			}
			if len(merged.Hosts) != 1 {
				t.Fatalf("expected 1 host, got %d", len(merged.Hosts))
			}
			ports := merged.Hosts[0].PortList()
			if len(ports) != 1 {
				t.Fatalf("expected 1 port, got %d", len(ports))
			}
			p := ports[0]
			if p.Service == nil || p.Service.Product != "Samba smbd" || p.Service.Version != "4.15.13" || p.Service.Method != "probed" {
				t.Fatalf("expected probed Samba service preserved, got %+v", p.Service)
			}
			if len(p.Service.CPEs) != 1 || p.Service.CPEs[0] != "cpe:/a:samba:samba:4.15.13" {
				t.Fatalf("expected CPE preserved, got %+v", p.Service.CPEs)
			}
			if len(p.Scripts) != 1 || p.Scripts[0].ID != "smb2-security-mode" {
				t.Fatalf("expected script preserved, got %+v", p.Scripts)
			}
			if len(p.Scripts[0].Tables) != 1 || p.Scripts[0].Tables[0].Key != "3:1:1" {
				t.Fatalf("expected nested script table preserved, got %+v", p.Scripts[0].Tables)
			}

			// Verify lossless XML round-trip.
			xmlBytes, err := merged.MarshalXMLBytes()
			if err != nil {
				t.Fatalf("marshal failed: %v", err)
			}
			if strings.Contains(string(xmlBytes), "xml-stylesheet") {
				t.Fatalf("unexpected xml-stylesheet header in output")
			}
			reparsed, err := ParseRun(xmlBytes)
			if err != nil {
				t.Fatalf("reparse failed: %v", err)
			}
			rp := reparsed.Hosts[0].PortList()[0]
			if len(rp.Scripts) != 1 || len(rp.Scripts[0].Tables) != 1 || rp.Scripts[0].Tables[0].Elements[0].Value != "Message signing enabled but not required" {
				t.Fatalf("round-trip lost nested script table/elem: %+v", rp.Scripts)
			}
		})
	}
}

func TestMergeParity_NewerWins(t *testing.T) {
	older := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host starttime="1700001000" endtime="1700001010">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.20" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.2p1" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:8.2p1</cpe>
        </service>
        <script id="ssh-hostkey" output="old-key-fingerprint-longer"/>
        <script id="banner" output="SSH-2.0-OpenSSH_8.2p1"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	newer := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700005000" xmloutputversion="1.05">
  <host starttime="1700005000" endtime="1700005010">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.20" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6p1" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:9.6p1</cpe>
        </service>
        <script id="ssh-hostkey" output="new-key"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	rOld, _ := ParseRun([]byte(older))
	rNew, _ := ParseRun([]byte(newer))

	// Even if newer is passed first in CLI args, timestamps decide parity!
	merged, _, err := MergeRuns([]*Run{rNew, rOld})
	if err != nil {
		t.Fatalf("merge failed: %v", err)
	}
	p := merged.Hosts[0].PortList()[0]
	if p.Service.Version != "9.6p1" {
		t.Fatalf("expected newer version 9.6p1 on parity, got %s", p.Service.Version)
	}
	if len(p.Service.CPEs) != 1 || p.Service.CPEs[0] != "cpe:/a:openbsd:openssh:9.6p1" {
		t.Fatalf("expected newer non-conflicting CPE, got %+v", p.Service.CPEs)
	}
	if len(p.Scripts) != 2 {
		t.Fatalf("expected union of 2 scripts (banner + ssh-hostkey), got %d", len(p.Scripts))
	}
	byID := map[string]Script{}
	for _, s := range p.Scripts {
		byID[s.ID] = s
	}
	if byID["ssh-hostkey"].Output != "new-key" {
		t.Fatalf("expected newer ssh-hostkey on parity, got %q", byID["ssh-hostkey"].Output)
	}
	if byID["banner"].Output != "SSH-2.0-OpenSSH_8.2p1" {
		t.Fatalf("expected unique older script 'banner' preserved, got %q", byID["banner"].Output)
	}
}

func TestMerge_IPv4_IPv6_MAC_TCP_UDP_SCTP(t *testing.T) {
	v4TCP := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="2" services="53,80"/>
  <host starttime="1700001000">
    <status state="up" reason="arp-response"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Acme"/>
    <ports>
      <port protocol="tcp" portid="53"><state state="open" reason="syn-ack"/><service name="domain"/></port>
    </ports>
  </host>
</nmaprun>`

	v4UDP := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001100" xmloutputversion="1.05">
  <scaninfo type="udp" protocol="udp" numservices="1" services="53"/>
  <host starttime="1700001100">
    <status state="up" reason="udp-response"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="udp" portid="53"><state state="open" reason="udp-response"/><service name="domain"/></port>
      <port protocol="sctp" portid="53"><state state="open" reason="init-ack"/><service name="domain"/></port>
    </ports>
  </host>
</nmaprun>`

	v6ScanA := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001200" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="1" services="443"/>
  <host starttime="1700001200">
    <status state="up" reason="nd-response"/>
    <address addr="2001:0db8:0000:0000::0001" addrtype="ipv6"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Acme"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https"/></port>
    </ports>
  </host>
</nmaprun>`

	v6ScanB := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001300" xmloutputversion="1.05">
  <scaninfo type="udp" protocol="udp" numservices="1" services="53"/>
  <host starttime="1700001300">
    <status state="up" reason="udp-response"/>
    <address addr="2001:db8::1" addrtype="ipv6"/>
    <ports>
      <port protocol="udp" portid="53"><state state="open" reason="udp-response"/><service name="domain"/></port>
    </ports>
  </host>
</nmaprun>`

	r1, _ := ParseRun([]byte(v4TCP))
	r2, _ := ParseRun([]byte(v4UDP))
	r3, _ := ParseRun([]byte(v6ScanA))
	r4, _ := ParseRun([]byte(v6ScanB))

	merged, stats, err := MergeRuns([]*Run{r1, r2, r3, r4})
	if err != nil {
		t.Fatalf("merge failed: %v", err)
	}

	// IPv4 and IPv6 kept separate despite sharing the same MAC; canonical IPv6 merged together.
	if len(merged.Hosts) != 2 {
		t.Fatalf("expected 2 hosts (1 ipv4 + 1 ipv6), got %d", len(merged.Hosts))
	}
	if merged.Hosts[0].Addresses[0].Addr != "10.0.0.5" {
		t.Fatalf("expected IPv4 host first, got %s", merged.Hosts[0].Addresses[0].Addr)
	}
	if merged.Hosts[1].Addresses[0].Addr != "2001:db8::1" {
		t.Fatalf("expected canonical IPv6 host second, got %s", merged.Hosts[1].Addresses[0].Addr)
	}

	// IPv4 host should have 53/tcp, 53/udp, 53/sctp without colliding.
	v4Ports := merged.Hosts[0].PortList()
	if len(v4Ports) != 3 {
		t.Fatalf("expected 3 ports on IPv4 host (tcp/udp/sctp 53), got %d: %+v", len(v4Ports), v4Ports)
	}
	if v4Ports[0].Protocol != "tcp" || v4Ports[1].Protocol != "udp" || v4Ports[2].Protocol != "sctp" {
		t.Fatalf("unexpected port protocol ordering: %+v", v4Ports)
	}

	// IPv6 host should have 443/tcp and 53/udp merged from both expanded and compressed IPv6 inputs.
	v6Ports := merged.Hosts[1].PortList()
	if len(v6Ports) != 2 {
		t.Fatalf("expected 2 ports on IPv6 host, got %d", len(v6Ports))
	}

	// Multiple <scaninfo> entries preserved (TCP + UDP).
	if len(merged.ScanInfo) < 2 {
		t.Fatalf("expected multiple scaninfo entries preserved, got %d", len(merged.ScanInfo))
	}

	// Stats & recomputed runstats.
	if stats.IPv4Hosts != 1 || stats.IPv6Hosts != 1 || stats.OpenTCPPorts != 2 || stats.OpenUDPPorts != 2 || stats.OpenOtherPorts != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if merged.RunStats == nil || merged.RunStats.Hosts == nil || merged.RunStats.Hosts.Total != 2 || merged.RunStats.Hosts.Up != 2 {
		t.Fatalf("unexpected runstats: %+v", merged.RunStats)
	}
}

func TestMergeFilters(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="down" reason="no-response"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
  </host>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.2" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      <port protocol="tcp" portid="9999"><state state="open"/><service name="tcpwrapped"/></port>
      <port protocol="udp" portid="161"><state state="open"/><service name="snmp"/></port>
    </ports>
  </host>
  <host>
    <status state="up" reason="nd-response"/>
    <address addr="2001:db8::2" addrtype="ipv6"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="closed"/></port>
    </ports>
  </host>
</nmaprun>`

	r, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// Test --up filter.
	upOnly, _, err := MergeRuns([]*Run{r}, WithUpOnly())
	if err != nil {
		t.Fatalf("upOnly merge: %v", err)
	}
	if len(upOnly.Hosts) != 2 {
		t.Fatalf("expected 2 up hosts, got %d", len(upOnly.Hosts))
	}

	// Test --open + --tcp + --no-tcpwrapped + --ipv4.
	filtered, _, err := MergeRuns([]*Run{r}, WithOpenOnly(), WithProtocols("tcp"), WithNoTCPWrapped(), WithIPv4Only())
	if err != nil {
		t.Fatalf("filtered merge: %v", err)
	}
	if len(filtered.Hosts) != 1 || len(filtered.Hosts[0].PortList()) != 1 || filtered.Hosts[0].PortList()[0].ID != 80 {
		t.Fatalf("unexpected filtered output: %+v", filtered.Hosts)
	}

	// Test CIDR include.
	pfxs, err := ParseCIDRList([]string{"2001:db8::/32"})
	if err != nil {
		t.Fatalf("ParseCIDRList: %v", err)
	}
	cidrFiltered, _, err := MergeRuns([]*Run{r}, WithIncludeCIDRs(pfxs))
	if err != nil {
		t.Fatalf("cidr merge: %v", err)
	}
	if len(cidrFiltered.Hosts) != 1 || cidrFiltered.Hosts[0].Addresses[0].Addr != "2001:db8::2" {
		t.Fatalf("expected only ipv6 CIDR match, got %+v", cidrFiltered.Hosts)
	}
}

func TestMerge_NoDNSAndHostnameScan_AndPerFileStats(t *testing.T) {
	// Scan 1: scanned with -n (no DNS resolution, newer timestamp).
	noDNSScan := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -n -p 80,443 10.0.0.10 10.0.0.11" start="1700005000" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="2" services="80,443"/>
  <host starttime="1700005000" endtime="1700005010">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <hostnames/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https"/></port>
    </ports>
  </host>
  <host starttime="1700005000" endtime="1700005010">
    <status state="down" reason="no-response"/>
    <address addr="10.0.0.11" addrtype="ipv4"/>
    <hostnames/>
  </host>
</nmaprun>`

	// Scan 2: scanned with hostnames (older timestamp, only 1 host).
	hostnameScan := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -p 80 app.example.com" start="1700001000" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="1" services="80"/>
  <host starttime="1700001000" endtime="1700001010">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <hostnames>
      <hostname name="app.example.com" type="user"/>
      <hostname name="web01.internal" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http"/></port>
    </ports>
  </host>
</nmaprun>`

	tmp := t.TempDir()
	fNoDNS := filepath.Join(tmp, "scan-no-dns.xml")
	fHost := filepath.Join(tmp, "scan-hostnames.xml")
	if err := os.WriteFile(fNoDNS, []byte(noDNSScan), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fHost, []byte(hostnameScan), 0644); err != nil {
		t.Fatal(err)
	}

	// Test both file orders: -n first (newer) + hostnames second (older), and vice versa.
	for _, tc := range []struct {
		name  string
		files []string
	}{
		{"nodns_then_hostnames", []string{fNoDNS, fHost}},
		{"hostnames_then_nodns", []string{fHost, fNoDNS}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			merged, stats, err := MergeFiles(tc.files)
			if err != nil {
				t.Fatalf("MergeFiles: %v", err)
			}

			// Verify 10.0.0.10 has both ports (80, 443) AND both hostnames preserved.
			if len(merged.Hosts) != 2 {
				t.Fatalf("expected 2 merged hosts, got %d", len(merged.Hosts))
			}
			h10 := merged.Hosts[0]
			if h10.Addresses[0].Addr != "10.0.0.10" {
				t.Fatalf("expected 10.0.0.10 first, got %s", h10.Addresses[0].Addr)
			}
			hns := h10.HostnameList()
			if len(hns) != 2 {
				t.Fatalf("expected 2 hostnames on 10.0.0.10, got %+v", hns)
			}
			if hns[0].Name != "app.example.com" || hns[1].Name != "web01.internal" {
				t.Fatalf("unexpected hostnames: %+v", hns)
			}
			if len(h10.PortList()) != 2 {
				t.Fatalf("expected ports 80 and 443 merged, got %+v", h10.PortList())
			}

			// Verify XML output actually carries <hostnames><hostname .../></hostnames>.
			xmlBytes, err := merged.MarshalXMLBytes()
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			xmlStr := string(xmlBytes)
			if !strings.Contains(xmlStr, `name="app.example.com"`) || !strings.Contains(xmlStr, `name="web01.internal"`) {
				t.Fatalf("hostnames missing in marshaled XML:\n%s", xmlStr)
			}

			// Verify per-file stats breakdown.
			if len(stats.FileStats) != 2 {
				t.Fatalf("expected 2 per-file stats entries, got %d", len(stats.FileStats))
			}
			summary := stats.String()
			if !strings.Contains(summary, "scan-no-dns.xml: 2 hosts (1 up)") {
				t.Fatalf("missing per-file count for scan-no-dns.xml in:\n%s", summary)
			}
			if !strings.Contains(summary, "scan-hostnames.xml: 1 host (1 up)") {
				t.Fatalf("missing per-file count for scan-hostnames.xml in:\n%s", summary)
			}
			if !strings.Contains(summary, "1 duplicate entries merged") {
				t.Fatalf("missing duplicate host count in:\n%s", summary)
			}
		})
	}
}

func TestParseRun_ISO88591Charset(t *testing.T) {
	// Include a non-ASCII Latin-1 byte (0xe9 = 'é') inside an iso-8859-1 XML document.
	raw := []byte("<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n" +
		"<nmaprun scanner=\"nmap\" start=\"1700001000\" xmloutputversion=\"1.04\">\n" +
		"  <host>\n" +
		"    <status state=\"up\" reason=\"syn-ack\"/>\n" +
		"    <address addr=\"10.0.0.50\" addrtype=\"ipv4\"/>\n" +
		"    <ports>\n" +
		"      <port protocol=\"tcp\" portid=\"80\">\n" +
		"        <state state=\"open\" reason=\"syn-ack\"/>\n" +
		"        <service name=\"http\" extrainfo=\"Caf\xe9 Server\"/>\n" +
		"      </port>\n" +
		"    </ports>\n" +
		"  </host>\n" +
		"</nmaprun>\n")

	run, err := ParseRun(raw)
	if err != nil {
		t.Fatalf("ParseRun failed on iso-8859-1 XML: %v", err)
	}
	if len(run.Hosts) != 1 || len(run.Hosts[0].PortList()) != 1 {
		t.Fatalf("unexpected parsed hosts: %+v", run.Hosts)
	}
	if got := run.Hosts[0].PortList()[0].Service.ExtraInfo; got != "Café Server" {
		t.Fatalf("expected UTF-8 decoded 'Café Server', got %q", got)
	}
}

func TestMerge_ThreeScanServiceOrderIndependenceAndCPEIsolation(t *testing.T) {
	scanA := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" version="7.93" xmloutputversion="1.04">
  <host starttime="1700001000" endtime="1700001010">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.40" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.49" method="probed" conf="10">
          <cpe>cpe:/a:apache:http_server:2.4.49</cpe>
        </service>
        <script id="http-title" output="Valid Title"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	scanB := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001500" version="7.94" xmloutputversion="1.05">
  <host starttime="1700001500" endtime="1700001510">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.40" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" ostype="Linux" method="probed" conf="10"/>
        <script id="http-title" output="ERROR: Script execution failed"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	scanC := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700002000" version="7.95" xmloutputversion="1.05">
  <host starttime="1700002000" endtime="1700002010">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.40" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.58" extrainfo="(Ubuntu)" method="probed" conf="10"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	rA, _ := ParseRun([]byte(scanA))
	rB, _ := ParseRun([]byte(scanB))
	rC, _ := ParseRun([]byte(scanC))

	// Regardless of order, scanC (newer 2.4.58) must win over scanA (2.4.49), backfill ostype=Linux,
	// NOT inherit stale 2.4.49 CPE, keep valid http-title over ERROR, and update XMLOutputVersion to 1.05.
	for _, tc := range []struct {
		name string
		runs []*Run
	}{
		{"ABC", []*Run{rA, rB, rC}},
		{"ACB", []*Run{rA, rC, rB}},
		{"CBA", []*Run{rC, rB, rA}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			merged, _, err := MergeRuns(tc.runs)
			if err != nil {
				t.Fatalf("merge: %v", err)
			}
			if merged.XMLOutputVersion != "1.05" {
				t.Fatalf("expected XMLOutputVersion 1.05, got %s", merged.XMLOutputVersion)
			}
			if merged.RunStats == nil || merged.RunStats.Finished == nil || merged.RunStats.Hosts == nil {
				t.Fatalf("expected DTD-compliant runstats with finished and hosts, got %+v", merged.RunStats)
			}
			p := merged.Hosts[0].PortList()[0]
			if p.Service.Product != "Apache httpd" || p.Service.Version != "2.4.58" {
				t.Fatalf("expected Apache httpd 2.4.58, got %+v", p.Service)
			}
			if p.Service.OSType != "Linux" {
				t.Fatalf("expected ostype=Linux backfilled, got %+v", p.Service)
			}
			if len(p.Service.CPEs) != 0 {
				t.Fatalf("expected stale 2.4.49 CPE NOT attached to 2.4.58, got %+v", p.Service.CPEs)
			}
			if len(p.Scripts) != 1 || p.Scripts[0].Output != "Valid Title" {
				t.Fatalf("expected valid script preserved over ERROR, got %+v", p.Scripts)
			}
		})
	}
}

func TestMerge_IPv6LinkLocalZoneCIDRFilter(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up" reason="nd-response"/>
    <address addr="fe80::1%eth0" addrtype="ipv6"/>
  </host>
</nmaprun>`

	r, err := ParseRun([]byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pfxs, err := ParseCIDRList([]string{"fe80::/10"})
	if err != nil {
		t.Fatalf("ParseCIDRList: %v", err)
	}
	excluded, _, err := MergeRuns([]*Run{r}, WithExcludeCIDRs(pfxs))
	if err != nil {
		t.Fatalf("exclude merge: %v", err)
	}
	if len(excluded.Hosts) != 0 {
		t.Fatalf("expected zoned link-local host to be excluded by fe80::/10, got %+v", excluded.Hosts)
	}
	included, _, err := MergeRuns([]*Run{r}, WithIncludeCIDRs(pfxs))
	if err != nil {
		t.Fatalf("include merge: %v", err)
	}
	if len(included.Hosts) != 1 {
		t.Fatalf("expected zoned link-local host to be included by fe80::/10, got %+v", included.Hosts)
	}
}

func TestMerge_SliceByServiceScriptAndHostnameGlob(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="web01.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="8443">
        <state state="open"/>
        <service name="http" tunnel="ssl"/>
        <script id="ssl-cert" output="CN=web01.corp.local"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="10.0.0.2" addrtype="ipv4"/>
    <hostnames><hostname name="cdn.cloudfront.net" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open"/>
        <service name="microsoft-ds"/>
      </port>
    </ports>
    <hostscript>
      <script id="smb-os-discovery" output="Windows Server"/>
    </hostscript>
  </host>
</nmaprun>`

	r, err := ParseRun([]byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// Hostname include/exclude glob.
	incHost, _, err := MergeRuns([]*Run{r}, WithIncludeHosts([]string{"*.corp.local"}))
	if err != nil || len(incHost.Hosts) != 1 || incHost.Hosts[0].Addresses[0].Addr != "10.0.0.1" {
		t.Fatalf("include-host failed: err=%v hosts=%+v", err, incHost)
	}
	excHost, _, err := MergeRuns([]*Run{r}, WithExcludeHosts([]string{"*.cloudfront.net"}))
	if err != nil || len(excHost.Hosts) != 1 || excHost.Hosts[0].Addresses[0].Addr != "10.0.0.1" {
		t.Fatalf("exclude-host failed: err=%v hosts=%+v", err, excHost)
	}

	// Service filter: "https" catches http with tunnel="ssl".
	httpsOnly, _, err := MergeRuns([]*Run{r}, WithServices([]string{"https"}))
	if err != nil || len(httpsOnly.Hosts) != 1 || len(httpsOnly.Hosts[0].PortList()) != 1 || httpsOnly.Hosts[0].PortList()[0].ID != 8443 {
		t.Fatalf("service https filter failed: err=%v hosts=%+v", err, httpsOnly)
	}

	// Script filter matching both port scripts (ssl-*) and host scripts (smb-*).
	scripted, _, err := MergeRuns([]*Run{r}, WithScripts([]string{"ssl-*", "smb-*"}))
	if err != nil || len(scripted.Hosts) != 2 {
		t.Fatalf("script filter expected 2 hosts (port script + host script), got err=%v len=%d", err, len(scripted.Hosts))
	}
	if len(scripted.Hosts[0].PortList()) != 1 || scripted.Hosts[0].PortList()[0].ID != 8443 {
		t.Fatalf("expected only port 8443 on host 0, got %+v", scripted.Hosts[0].PortList())
	}
	if len(scripted.Hosts[1].HostScriptList()) != 1 || scripted.Hosts[1].HostScriptList()[0].ID != "smb-os-discovery" {
		t.Fatalf("expected smb-os-discovery hostscript preserved on host 1, got %+v", scripted.Hosts[1].HostScriptList())
	}
}
