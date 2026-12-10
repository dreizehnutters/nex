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
