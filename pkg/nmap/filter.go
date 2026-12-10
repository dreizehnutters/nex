package nmap

import (
	"net/netip"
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

	portFilteringActive := opts.openOnly ||
		len(opts.protocols) > 0 ||
		len(opts.includePorts) > 0 ||
		len(opts.excludePorts) > 0 ||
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
		keptPorts = append(keptPorts, p)
	}

	// Drop hosts with no remaining ports when positive port selection is active,
	// or when all of a host's ports were stripped by --no-tcpwrapped.
	if len(keptPorts) == 0 && (opts.openOnly || len(opts.includePorts) > 0 || len(opts.protocols) > 0 || (opts.noTCPWrapped && len(h.PortList()) > 0)) {
		return Host{}, false
	}

	if h.Ports != nil {
		cp := *h.Ports
		cp.Ports = keptPorts
		if opts.openOnly || len(opts.protocols) > 0 || len(opts.includePorts) > 0 || len(opts.excludePorts) > 0 {
			cp.ExtraPorts = nil
		}
		h.Ports = &cp
	}

	return h, true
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
