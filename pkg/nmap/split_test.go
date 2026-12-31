package nmap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSplitToDir_XMLNmapAndGnmap(t *testing.T) {
	tmp := t.TempDir()

	xmlContent := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="2001:db8::1" addrtype="ipv6"/>
    <ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports>
  </host>
</nmaprun>`

	nmapContent := `# Nmap 7.94 scan initiated
Nmap scan report for app.local (10.0.0.1)
Host is up.
80/tcp open http
Nmap scan report for 2001:db8::1
Host is up.
443/tcp open https
# Nmap done at ...
`

	gnmapContent := `# Nmap 7.94 scan initiated
Host: 10.0.0.1 (app.local)	Status: Up
Host: 10.0.0.1 (app.local)	Ports: 80/open/tcp//http///
Host: 2001:db8::1 ()	Status: Up
Host: 2001:db8::1 ()	Ports: 443/open/tcp//https///
# Nmap done at ...
`

	xmlFile := filepath.Join(tmp, "scan.xml")
	nmapFile := filepath.Join(tmp, "scan.nmap")
	gnmapFile := filepath.Join(tmp, "scan.gnmap")
	for p, c := range map[string]string{xmlFile: xmlContent, nmapFile: nmapContent, gnmapFile: gnmapContent} {
		if err := os.WriteFile(p, []byte(c), 0644); err != nil {
			t.Fatal(err)
		}
	}

	outDir := filepath.Join(tmp, "per-host")
	if err := XMLSplitToDir(xmlFile, outDir, ""); err != nil {
		t.Fatalf("XMLSplitToDir: %v", err)
	}
	if err := NmapSplitToDir(nmapFile, outDir, ""); err != nil {
		t.Fatalf("NmapSplitToDir: %v", err)
	}
	if err := GnmapSplitToDir(gnmapFile, outDir, ""); err != nil {
		t.Fatalf("GnmapSplitToDir: %v", err)
	}

	// Ensure flat files directly inside outDir (no nested hosts/ directory).
	if _, err := os.Stat(filepath.Join(outDir, "hosts")); !os.IsNotExist(err) {
		t.Fatalf("unexpected nested hosts/ directory inside outDir")
	}

	for _, name := range []string{
		"10.0.0.1.xml", "2001-db8--1.xml",
		"10.0.0.1.nmap", "2001-db8--1.nmap",
		"10.0.0.1.gnmap", "2001-db8--1.gnmap",
	} {
		p := filepath.Join(outDir, name)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("expected %s in outDir: %v", name, err)
		}
		if strings.HasSuffix(name, ".xml") {
			parsed, err := ParseRun(data)
			if err != nil {
				t.Fatalf("parse split %s: %v", name, err)
			}
			if len(parsed.Hosts) != 1 || parsed.RunStats == nil || parsed.RunStats.Hosts.Total != 1 {
				t.Fatalf("unexpected split XML stats for %s: %+v", name, parsed.RunStats)
			}
		}
	}

	// Also verify custom name suffix mode.
	suffixDir := filepath.Join(tmp, "with-suffix")
	if err := XMLSplitToDir(xmlFile, suffixDir, "tcp"); err != nil {
		t.Fatalf("XMLSplitToDir with suffix: %v", err)
	}
	if _, err := os.Stat(filepath.Join(suffixDir, "10.0.0.1-tcp.xml")); err != nil {
		t.Fatalf("expected 10.0.0.1-tcp.xml: %v", err)
	}
}
