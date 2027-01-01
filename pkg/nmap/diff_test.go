package nmap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiffRuns_AllModesAndXMLValidity(t *testing.T) {
	baselineXML := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="3" services="22,80,445"/>
  <host starttime="1700001000">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.2p1" method="probed" conf="10"/>
        <script id="clock-skew" output="1s"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="Samba" version="4.13" method="probed" conf="10"/>
      </port>
    </ports>
  </host>
  <host starttime="1700001000">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.99" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="23">
        <state state="open" reason="syn-ack"/>
        <service name="telnet"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	currentXML := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700009000" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="3" services="22,80,445"/>
  <host starttime="1700009000">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6p1" method="probed" conf="10"/>
        <script id="clock-skew" output="5s"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.24" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="closed" reason="reset"/>
        <service name="microsoft-ds"/>
      </port>
    </ports>
  </host>
  <host starttime="1700009000">
    <status state="up" reason="nd-response"/>
    <address addr="2001:db8::50" addrtype="ipv6"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	baseRun, err := ParseRun([]byte(baselineXML))
	if err != nil {
		t.Fatalf("parse baseline: %v", err)
	}
	currRun, err := ParseRun([]byte(currentXML))
	if err != nil {
		t.Fatalf("parse current: %v", err)
	}

	ignore := map[string]struct{}{"clock-skew": {}}

	// 1. Mode: all
	allDiff, allStats := DiffRuns(baseRun, currRun, DiffOptions{Mode: DiffModeAll, IgnoreScripts: ignore})
	if allStats.HostsAdded != 1 || allStats.HostsRemoved != 1 || allStats.HostsChanged != 1 {
		t.Fatalf("unexpected host diff stats: %+v", allStats)
	}
	if allStats.PortsAdded != 2 || allStats.PortsRemoved != 2 || allStats.PortsChanged != 1 {
		t.Fatalf("unexpected port diff stats: %+v", allStats)
	}
	if len(allDiff.Hosts) != 3 {
		t.Fatalf("expected 3 hosts in all diff, got %d", len(allDiff.Hosts))
	}

	// Ensure clock-skew was ignored on 10.0.0.10 port 22, while version upgrade was captured.
	h10 := allDiff.Hosts[0]
	var p22 *Port
	for i := range h10.PortList() {
		if h10.PortList()[i].ID == 22 {
			p := h10.PortList()[i]
			p22 = &p
		}
	}
	if p22 == nil {
		t.Fatalf("expected port 22 in changed host")
	}
	var diffOut string
	for _, s := range p22.Scripts {
		if s.ID == "nex-diff" {
			diffOut = s.Output
		}
	}
	if !strings.Contains(diffOut, "8.2p1") || !strings.Contains(diffOut, "9.6p1") {
		t.Fatalf("expected OpenSSH version diff in nex-diff script, got %q", diffOut)
	}
	if strings.Contains(diffOut, "clock-skew") {
		t.Fatalf("expected clock-skew to be ignored, got %q", diffOut)
	}

	// Verify XML round-trip validity.
	xmlBytes, err := allDiff.MarshalXMLBytes()
	if err != nil {
		t.Fatalf("marshal diff xml: %v", err)
	}
	if _, err := ParseRun(xmlBytes); err != nil {
		t.Fatalf("diff xml failed re-parse: %v", err)
	}

	// 2. Mode: removed (improvements only)
	remDiff, remStats := DiffRuns(baseRun, currRun, DiffOptions{Mode: DiffModeRemoved})
	if remStats.HostsRemoved != 1 || remStats.PortsRemoved != 2 || remStats.PortsAdded != 0 {
		t.Fatalf("unexpected removed stats: %+v", remStats)
	}
	if len(remDiff.Hosts) != 2 {
		t.Fatalf("expected 2 hosts with remediated ports (10.0.0.10 and 10.0.0.99), got %d", len(remDiff.Hosts))
	}
	for _, h := range remDiff.Hosts {
		for _, p := range h.PortList() {
			if p.State.State != "open" || p.State.Reason != "remediated" {
				t.Fatalf("expected removed mode ports to have state=open reason=remediated for NmapView, got %+v", p.State)
			}
		}
	}

	// 3. Mode: added (regressions only)
	addDiff, addStats := DiffRuns(baseRun, currRun, DiffOptions{Mode: DiffModeAdded})
	if addStats.HostsAdded != 1 || addStats.PortsAdded != 2 || addStats.PortsRemoved != 0 {
		t.Fatalf("unexpected added stats: %+v", addStats)
	}
	if len(addDiff.Hosts) != 2 {
		t.Fatalf("expected 2 hosts with newly opened ports (10.0.0.10 and 2001:db8::50), got %d", len(addDiff.Hosts))
	}

	// 4. Mode: changed (only modified open ports)
	chgDiff, chgStats := DiffRuns(baseRun, currRun, DiffOptions{Mode: DiffModeChanged, IgnoreScripts: ignore})
	if chgStats.PortsChanged != 1 || len(chgDiff.Hosts) != 1 {
		t.Fatalf("unexpected changed stats: %+v, hosts=%d", chgStats, len(chgDiff.Hosts))
	}

	// 5. Identical runs produce zero changes.
	noopDiff, noopStats := DiffRuns(baseRun, baseRun, DiffOptions{Mode: DiffModeAll})
	if noopStats.HasChanges() || len(noopDiff.Hosts) != 0 {
		t.Fatalf("expected no changes for identical runs, got stats=%+v hosts=%d", noopStats, len(noopDiff.Hosts))
	}
}

func TestDiffRuns_IncludeClosedValidStateAndStructuredScriptDiff(t *testing.T) {
	baseXML := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.7" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https"/>
        <script id="ssl-cert" output="same summary"><elem key="cn">old.example</elem></script>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="filtered" reason="no-response"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	currXML := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700002000" xmloutputversion="1.05">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.7" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https"/>
        <script id="ssl-cert" output="same summary"><elem key="cn">new.example</elem></script>
      </port>
    </ports>
  </host>
</nmaprun>`

	baseRun, _ := ParseRun([]byte(baseXML))
	currRun, _ := ParseRun([]byte(currXML))

	diffRun, stats := DiffRuns(baseRun, currRun, DiffOptions{Mode: DiffModeAll, IncludeClosed: true})
	if stats.PortsChanged != 2 {
		t.Fatalf("expected 2 changed ports (443 structured script + 8080 filtered->absent), got %+v", stats)
	}
	for _, p := range diffRun.Hosts[0].PortList() {
		if p.State.State == "absent" {
			t.Fatalf("emitted invalid Nmap port state 'absent' for port %d", p.ID)
		}
	}
}

func TestWriteDiffDir_EmitsAllFourXMLFiles(t *testing.T) {
	baseXML := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2"/></port>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
    </ports>
  </host>
</nmaprun>`

	currXML := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700002000" xmloutputversion="1.05">
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
    </ports>
  </host>
</nmaprun>`

	baseRun, _ := ParseRun([]byte(baseXML))
	currRun, _ := ParseRun([]byte(currXML))

	outDir := filepath.Join(t.TempDir(), "deltas")
	stats, err := WriteDiffDir(baseRun, currRun, outDir, DiffOptions{})
	if err != nil {
		t.Fatalf("WriteDiffDir: %v", err)
	}
	if stats.PortsAdded != 1 || stats.PortsRemoved != 1 || stats.PortsChanged != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	for _, name := range []string{"all.xml", "added.xml", "removed.xml", "changed.xml"} {
		p := filepath.Join(outDir, name)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("expected %s to exist: %v", name, err)
		}
		parsed, err := ParseRun(data)
		if err != nil {
			t.Fatalf("%s failed XML parse: %v", name, err)
		}
		if len(parsed.Hosts) != 1 {
			t.Fatalf("%s expected 1 host, got %d", name, len(parsed.Hosts))
		}
	}
}

func TestDiffRuns_ProtocolMismatch_CommonProtocols_AndPortsOnly(t *testing.T) {
	// Deep baseline: TCP + UDP + extra NSE scripts + OpenSSH 8.2.
	baseXML := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="2" services="22,80"/>
  <scaninfo type="udp" protocol="udp" numservices="2" services="161,5353"/>
  <host>
    <status state="up"/>
    <address addr="10.111.220.16" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1" method="probed" conf="10"/>
        <script id="http-security-headers" output="HSTS missing"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
      </port>
      <port protocol="udp" portid="161">
        <state state="open"/>
        <service name="snmp"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="10.111.220.21" addrtype="ipv4"/>
    <ports>
      <port protocol="udp" portid="5353">
        <state state="open"/>
        <service name="zeroconf"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	// Quick TCP-only retest: port 80 stopped, OpenSSH banner slightly different, no UDP scan, no extra NSE scripts.
	currXML := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700009000" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="2" services="22,80"/>
  <host>
    <status state="up"/>
    <address addr="10.111.220.16" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed"/>
      </port>
    </ports>
  </host>
</nmaprun>`

	baseRun, err := ParseRun([]byte(baseXML))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	currRun, err := ParseRun([]byte(currXML))
	if err != nil {
		t.Fatalf("parse curr: %v", err)
	}

	// 1. DetectProtocolMismatch spots UDP only in baseline.
	onlyBase, onlyCurr := DetectProtocolMismatch(baseRun, currRun)
	if len(onlyBase) != 1 || onlyBase[0] != "udp" || len(onlyCurr) != 0 {
		t.Fatalf("unexpected mismatch: onlyBase=%v onlyCurr=%v", onlyBase, onlyCurr)
	}

	// 2. Default DiffOptions{} auto-intersects common protocols AND ignores asymmetric missing script (http-security-headers).
	defRun, defStats := DiffRuns(baseRun, currRun, DiffOptions{Mode: DiffModeAll})
	if defStats.HostsRemoved != 0 || defStats.HostsAdded != 0 || defStats.HostsChanged != 1 {
		t.Fatalf("default diff expected 0 removed hosts (UDP-only host skipped), got %+v", defStats)
	}
	if defStats.PortsRemoved != 1 || defStats.PortsChanged != 1 || defStats.PortsAdded != 0 {
		t.Fatalf("default diff expected 1 remediated TCP port + 1 service version change, got %+v", defStats)
	}
	// Asymmetric script http-security-headers should NOT be reported in default smart mode.
	for _, p := range defRun.Hosts[0].PortList() {
		if p.ID == 22 {
			for _, sc := range p.Scripts {
				if sc.ID == "nex-diff" && strings.Contains(sc.Output, "http-security-headers") {
					t.Fatalf("default diff should not flag asymmetric missing script, got %q", sc.Output)
				}
			}
		}
	}

	// 3. StrictScripts flags asymmetric missing scripts, and AllProtocols includes unscanned UDP ports.
	strictRun, strictStats := DiffRuns(baseRun, currRun, DiffOptions{
		Mode:          DiffModeAll,
		AllProtocols:  true,
		StrictScripts: true,
	})
	if strictStats.HostsRemoved != 1 || strictStats.PortsRemoved != 3 {
		t.Fatalf("AllProtocols expected UDP-only host + 2 UDP ports + 1 TCP port removed, got %+v", strictStats)
	}
	foundStrictScript := false
	for _, h := range strictRun.Hosts {
		for _, p := range h.PortList() {
			if p.ID == 22 {
				for _, sc := range p.Scripts {
					if sc.ID == "nex-diff" && strings.Contains(sc.Output, "-http-security-headers") {
						foundStrictScript = true
					}
				}
			}
		}
	}
	if !foundStrictScript {
		t.Fatalf("StrictScripts expected -http-security-headers on port 22")
	}

	// 4. PortsOnly reports ONLY the actually stopped 80/tcp port (no false UDP or service/script noise).
	diffRun, stats := DiffRuns(baseRun, currRun, DiffOptions{
		Mode:      DiffModeAll,
		PortsOnly: true,
	})
	if stats.HostsRemoved != 0 || stats.HostsAdded != 0 || stats.HostsChanged != 1 {
		t.Fatalf("expected only 1 changed host (UDP-only host skipped), got %+v", stats)
	}
	if stats.PortsRemoved != 1 || stats.PortsChanged != 0 || stats.PortsAdded != 0 {
		t.Fatalf("expected only 1 remediated TCP port and 0 service/script changes, got %+v", stats)
	}
	if len(diffRun.Hosts) != 1 || len(diffRun.Hosts[0].PortList()) != 1 || diffRun.Hosts[0].PortList()[0].ID != 80 {
		t.Fatalf("expected only port 80/tcp on 10.111.220.16, got %+v", diffRun.Hosts)
	}
}
