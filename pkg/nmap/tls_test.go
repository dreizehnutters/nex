package nmap

import (
	"slices"
	"testing"
)

func TestView_GetTLSLines_DirectTLSStartTLSAndIPv6(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700001000" xmloutputversion="1.05">
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="mail.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="25">
        <state state="open"/>
        <service name="smtp" product="Postfix smtpd"/>
        <script id="ssl-cert" output="Subject: CN=mail.corp.local"/>
      </port>
      <port protocol="tcp" portid="110"><state state="open"/><service name="pop3"/></port>
      <port protocol="tcp" portid="143"><state state="open"/><service name="imap"/></port>
      <port protocol="tcp" portid="389"><state state="open"/><service name="ldap"/></port>
      <port protocol="tcp" portid="465"><state state="open"/><service name="smtp" tunnel="ssl"/></port>
      <port protocol="tcp" portid="587"><state state="open"/><service name="submission"/></port>
      <port protocol="tcp" portid="636"><state state="open"/><service name="ldaps"/></port>
      <port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      <port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port>
      <port protocol="udp" portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="2001:db8::10" addrtype="ipv6"/>
    <ports>
      <port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/></port>
      <port protocol="tcp" portid="9443"><state state="open"/><service name="unknown"/><script id="ssl-enum-ciphers" output="TLSv1.3"/></port>
    </ports>
  </host>
</nmaprun>`

	run, err := ParseRun([]byte(xmlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := NewNmapView(run)

	// 1. Default: direct TLS + STARTTLS (25/smtp with ssl-cert MUST still be --starttls smtp;
	// 465/smtp with tunnel="ssl" MUST be direct TLS; closed/UDP/plain HTTP excluded).
	got := v.GetTLSLines(TLSOptions{})
	want := []string{
		"--starttls smtp 10.0.0.5:25",
		"--starttls pop3 10.0.0.5:110",
		"--starttls imap 10.0.0.5:143",
		"--starttls ldap 10.0.0.5:389",
		"10.0.0.5:465",
		"--starttls smtp 10.0.0.5:587",
		"10.0.0.5:636",
		"--starttls postgres 10.0.0.5:5432",
		"[2001:db8::10]:8443",
		"[2001:db8::10]:9443",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("TLS targets mismatch:\ngot:  %q\nwant: %q", got, want)
	}

	// 2. --starttls-only
	startTLSOnly := v.GetTLSLines(TLSOptions{StartTLSOnly: true})
	wantStartTLS := []string{
		"--starttls smtp 10.0.0.5:25",
		"--starttls pop3 10.0.0.5:110",
		"--starttls imap 10.0.0.5:143",
		"--starttls ldap 10.0.0.5:389",
		"--starttls smtp 10.0.0.5:587",
		"--starttls postgres 10.0.0.5:5432",
	}
	if !slices.Equal(startTLSOnly, wantStartTLS) {
		t.Fatalf("starttls-only mismatch:\ngot:  %q\nwant: %q", startTLSOnly, wantStartTLS)
	}

	// 3. --no-starttls (direct TLS only)
	directOnly := v.GetTLSLines(TLSOptions{NoStartTLS: true})
	wantDirect := []string{
		"10.0.0.5:465",
		"10.0.0.5:636",
		"[2001:db8::10]:8443",
		"[2001:db8::10]:9443",
	}
	if !slices.Equal(directOnly, wantDirect) {
		t.Fatalf("no-starttls mismatch:\ngot:  %q\nwant: %q", directOnly, wantDirect)
	}

	// 4. --hostnames appends SNI hostname targets.
	withHostnames := v.GetTLSLines(TLSOptions{IncludeHostnames: true, NoStartTLS: true})
	if !slices.Contains(withHostnames, "mail.corp.local:465") || !slices.Contains(withHostnames, "mail.corp.local:636") {
		t.Fatalf("expected SNI hostname targets in %q", withHostnames)
	}
}
