package nmap

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// TLSTarget represents a direct TLS or STARTTLS target suitable for testssl.sh --file.
type TLSTarget struct {
	Host     string
	Port     uint16
	StartTLS string // empty for direct TLS; e.g. "smtp", "imap", "pop3", "ldap", "postgres"
}

// String formats the target as a testssl.sh --file line.
func (t TLSTarget) String() string {
	if t.StartTLS != "" {
		return fmt.Sprintf("--starttls %s %s:%d", t.StartTLS, t.Host, t.Port)
	}
	return fmt.Sprintf("%s:%d", t.Host, t.Port)
}

// TLSOptions configures how TLS / STARTTLS targets are extracted from a View.
type TLSOptions struct {
	IncludeHostnames bool
	StartTLSOnly     bool
	NoStartTLS       bool
	ViewOptions      ViewOptions
}

// GetTLSTargets returns deduplicated, deterministically sorted TLS and STARTTLS targets
// for strictly open TCP ports across all hosts matching opts.ViewOptions.
func (v *View) GetTLSTargets(opts TLSOptions) []TLSTarget {
	type ipKey struct {
		ip       netip.Addr
		port     uint16
		startTLS string
	}
	type hostKey struct {
		host     string
		port     uint16
		startTLS string
	}

	ipSet := make(map[ipKey]struct{})
	hostSet := make(map[hostKey]struct{})

	for _, h := range v.GetHostsWithOptions(opts.ViewOptions) {
		ips := h.IPAddresses()
		hns := h.HostnameList()

		for _, p := range h.PortList() {
			if !p.IsStrictlyOpen() || !strings.EqualFold(p.Protocol, "tcp") {
				continue
			}
			port := int(p.ID)
			if slices.Contains(v.excludePorts, port) {
				continue
			}
			if len(v.includePorts) > 0 && !slices.Contains(v.includePorts, port) {
				continue
			}
			if strings.EqualFold(p.ServiceName(), "tcpwrapped") {
				continue
			}

			isTLS, startTLS := classifyTLSPort(p)
			if !isTLS {
				continue
			}
			if opts.StartTLSOnly && startTLS == "" {
				continue
			}
			if opts.NoStartTLS && startTLS != "" {
				continue
			}

			for _, ip := range ips {
				ipSet[ipKey{ip: ip, port: p.ID, startTLS: startTLS}] = struct{}{}
			}
			if opts.IncludeHostnames {
				for _, hn := range hns {
					if name := strings.TrimSpace(hn.Name); name != "" {
						hostSet[hostKey{host: name, port: p.ID, startTLS: startTLS}] = struct{}{}
					}
				}
			}
		}
	}

	ipList := make([]ipKey, 0, len(ipSet))
	for k := range ipSet {
		ipList = append(ipList, k)
	}
	sort.Slice(ipList, func(i, j int) bool {
		if cmp := CompareAddr(ipList[i].ip, ipList[j].ip); cmp != 0 {
			return cmp < 0
		}
		if ipList[i].port != ipList[j].port {
			return ipList[i].port < ipList[j].port
		}
		return ipList[i].startTLS < ipList[j].startTLS
	})

	hostList := make([]hostKey, 0, len(hostSet))
	for k := range hostSet {
		hostList = append(hostList, k)
	}
	sort.Slice(hostList, func(i, j int) bool {
		if hostList[i].host != hostList[j].host {
			return hostList[i].host < hostList[j].host
		}
		if hostList[i].port != hostList[j].port {
			return hostList[i].port < hostList[j].port
		}
		return hostList[i].startTLS < hostList[j].startTLS
	})

	out := make([]TLSTarget, 0, len(ipList)+len(hostList))
	for _, k := range ipList {
		out = append(out, TLSTarget{
			Host:     formatHostForURL(k.ip),
			Port:     k.port,
			StartTLS: k.startTLS,
		})
	}
	for _, k := range hostList {
		out = append(out, TLSTarget{
			Host:     k.host,
			Port:     k.port,
			StartTLS: k.startTLS,
		})
	}
	return out
}

// GetTLSLines returns the formatted testssl.sh --file lines for all matching targets.
func (v *View) GetTLSLines(opts TLSOptions) []string {
	targets := v.GetTLSTargets(opts)
	lines := make([]string, len(targets))
	for i, t := range targets {
		lines[i] = t.String()
	}
	return lines
}

// classifyTLSPort determines whether a TCP port is a direct TLS service or a STARTTLS-capable
// service, returning the testssl.sh --starttls protocol name when applicable.
func classifyTLSPort(p Port) (isTLS bool, startTLS string) {
	svcName := ""
	tunnel := ""
	if p.Service != nil {
		svcName = strings.ToLower(strings.TrimSpace(p.Service.Name))
		tunnel = strings.ToLower(strings.TrimSpace(p.Service.Tunnel))
	}

	// 1. Explicit implicit TLS (tunnel="ssl" or known implicit-TLS service names).
	if tunnel == "ssl" {
		return true, ""
	}
	switch svcName {
	case "https", "https-alt", "ssl", "smtps", "imaps", "pop3s", "ldaps", "ftps", "ftps-data", "nntps", "ircs", "telnets", "xmpps", "sips":
		return true, ""
	}

	// 2. STARTTLS-capable protocols (checked before generic ssl-* script fallback because Nmap's
	// ssl-cert / ssl-enum-ciphers scripts negotiate STARTTLS automatically on cleartext ports).
	if proto := startTLSProtoFromService(svcName); proto != "" {
		return true, proto
	}
	if svcName == "" || svcName == "unknown" {
		if proto := startTLSProtoFromScripts(p.Scripts); proto != "" {
			return true, proto
		}
	}

	// 3. Fallback: any other port with ssl-* or tls-* NSE scripts is treated as direct TLS.
	for _, sc := range p.Scripts {
		id := strings.ToLower(strings.TrimSpace(sc.ID))
		if strings.HasPrefix(id, "ssl-") || strings.HasPrefix(id, "tls-") {
			return true, ""
		}
	}

	return false, ""
}

func startTLSProtoFromService(svcName string) string {
	switch svcName {
	case "smtp", "submission":
		return "smtp"
	case "pop3":
		return "pop3"
	case "imap":
		return "imap"
	case "ftp":
		return "ftp"
	case "ldap":
		return "ldap"
	case "postgresql", "postgres":
		return "postgres"
	case "mysql":
		return "mysql"
	case "xmpp-client", "xmpp", "jabber":
		return "xmpp"
	case "xmpp-server":
		return "xmpp-server"
	case "nntp":
		return "nntp"
	case "irc", "ircu":
		return "irc"
	case "lmtp":
		return "lmtp"
	case "sieve":
		return "sieve"
	default:
		return ""
	}
}

func startTLSProtoFromScripts(scripts []Script) string {
	for _, sc := range scripts {
		id := strings.ToLower(strings.TrimSpace(sc.ID))
		switch {
		case strings.HasPrefix(id, "smtp-"):
			return "smtp"
		case strings.HasPrefix(id, "pop3-"):
			return "pop3"
		case strings.HasPrefix(id, "imap-"):
			return "imap"
		case strings.HasPrefix(id, "ftp-"):
			return "ftp"
		case strings.HasPrefix(id, "ldap-"):
			return "ldap"
		case strings.HasPrefix(id, "pgsql-"):
			return "postgres"
		case strings.HasPrefix(id, "mysql-"):
			return "mysql"
		case strings.HasPrefix(id, "xmpp-"):
			return "xmpp"
		}
	}
	return ""
}
