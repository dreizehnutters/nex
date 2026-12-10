package nmap

import (
	"net/netip"
	"path/filepath"
	"strings"
)

func applyHostFilters(h Host, opts *Options) (Host, bool) {
	if opts == nil {
		return h, true
	}

	// Host up filter.
	if opts.upOnly && !strings.EqualFold(h.Status.State, "up") && !hasOpenPorts(&h) {
		return Host{}, false
	}

	// IP family & CIDR filters.
	ip, _, hasIP := h.PrimaryIP()
	if hasIP {
		if opts.ipv4Only && !opts.ipv6Only && !ip.Is4() {
			return Host{}, false
		}
		if opts.ipv6Only && !opts.ipv4Only && !ip.Is6() {
			return Host{}, false
		}
		if len(opts.excludeCIDRs) > 0 && ipMatchesAnyPrefix(ip, opts.excludeCIDRs) {
			return Host{}, false
		}
		if len(opts.includeCIDRs) > 0 && !ipMatchesAnyPrefix(ip, opts.includeCIDRs) {
			return Host{}, false
		}
	} else if opts.ipv4Only || opts.ipv6Only || len(opts.includeCIDRs) > 0 {
		return Host{}, false
	}

	// Hostname glob filters.
	if len(opts.excludeHosts) > 0 {
		for _, hn := range h.HostnameList() {
			if matchesAnyGlob(hn.Name, opts.excludeHosts) {
				return Host{}, false
			}
		}
	}
	if len(opts.includeHosts) > 0 {
		matched := false
		for _, hn := range h.HostnameList() {
			if matchesAnyGlob(hn.Name, opts.includeHosts) {
				matched = true
				break
			}
		}
		if !matched {
			return Host{}, false
		}
	}

	// Host-level script filtering when --script is set.
	var matchedHostScripts []Script
	if len(opts.scripts) > 0 {
		for _, sc := range h.HostScriptList() {
			if matchesAnyGlob(sc.ID, opts.scripts) {
				matchedHostScripts = append(matchedHostScripts, sc)
			}
		}
	}

	portFilteringActive := opts.openOnly ||
		len(opts.protocols) > 0 ||
		len(opts.includePorts) > 0 ||
		len(opts.excludePorts) > 0 ||
		len(opts.services) > 0 ||
		len(opts.scripts) > 0 ||
		opts.noTCPWrapped

	if !portFilteringActive {
		return h, true
	}

	var keptPorts []Port
	for _, p := range h.PortList() {
		if opts.openOnly && !p.IsOpen() {
			continue
		}
		if len(opts.protocols) > 0 {
			if _, ok := opts.protocols[strings.ToLower(p.Protocol)]; !ok {
				continue
			}
		}
		if len(opts.excludePorts) > 0 {
			if _, excluded := opts.excludePorts[p.ID]; excluded {
				continue
			}
		}
		if len(opts.includePorts) > 0 {
			if _, included := opts.includePorts[p.ID]; !included {
				continue
			}
		}
		if opts.noTCPWrapped && strings.EqualFold(p.ServiceName(), "tcpwrapped") {
			continue
		}
		if len(opts.services) > 0 && !portMatchesServices(p, opts.services) {
			continue
		}
		if len(opts.scripts) > 0 && !portMatchesScripts(p, opts.scripts) {
			continue
		}
		keptPorts = append(keptPorts, p)
	}

	// Drop hosts when positive selection leaves nothing matching.
	positivePortFilter := opts.openOnly || len(opts.includePorts) > 0 || len(opts.protocols) > 0 || len(opts.services) > 0
	if len(opts.scripts) > 0 {
		if len(keptPorts) == 0 && (len(matchedHostScripts) == 0 || positivePortFilter) {
			return Host{}, false
		}
		if len(matchedHostScripts) > 0 {
			h.HostScript = &ScriptGroup{Scripts: matchedHostScripts}
		} else {
			h.HostScript = nil
		}
	} else if len(keptPorts) == 0 && (positivePortFilter || (opts.noTCPWrapped && len(h.PortList()) > 0)) {
		return Host{}, false
	}

	if h.Ports != nil {
		cp := *h.Ports
		cp.Ports = keptPorts
		if opts.openOnly || len(opts.protocols) > 0 || len(opts.includePorts) > 0 || len(opts.excludePorts) > 0 || len(opts.services) > 0 || len(opts.scripts) > 0 {
			cp.ExtraPorts = nil
		}
		h.Ports = &cp
	}

	return h, true
}

func portMatchesServices(p Port, patterns []string) bool {
	name := strings.ToLower(strings.TrimSpace(p.ServiceName()))
	if name != "" && matchesAnyGlob(name, patterns) {
		return true
	}
	// Also treat SSL-tunneled HTTP as "https" so --service https catches tunnel="ssl" name="http".
	if p.Service != nil && strings.EqualFold(p.Service.Tunnel, "ssl") && strings.HasPrefix(name, "http") {
		if matchesAnyGlob("https", patterns) {
			return true
		}
	}
	return false
}

func portMatchesScripts(p Port, patterns []string) bool {
	for _, sc := range p.Scripts {
		if matchesAnyGlob(sc.ID, patterns) {
			return true
		}
	}
	return false
}

func matchesAnyGlob(value string, patterns []string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return false
	}
	for _, pat := range patterns {
		if pat == v {
			return true
		}
		if ok, err := filepath.Match(pat, v); err == nil && ok {
			return true
		}
	}
	return false
}

func ipMatchesAnyPrefix(ip netip.Addr, prefixes []netip.Prefix) bool {
	ipNoZone := ip.WithZone("")
	for _, pfx := range prefixes {
		if pfx.Contains(ipNoZone) {
			return true
		}
	}
	return false
}
