package nmap

import (
	"fmt"
	"net/netip"
	"strings"
)

type Options struct {
	upOnly       bool
	openOnly     bool
	ipv4Only     bool
	ipv6Only     bool
	protocols    map[string]struct{}
	includeCIDRs []netip.Prefix
	excludeCIDRs []netip.Prefix
	includeHosts []string
	excludeHosts []string
	includePorts map[uint16]struct{}
	excludePorts map[uint16]struct{}
	services     []string
	scripts      []string
	noTCPWrapped bool
}

type Option func(*Options)

func WithUpOnly() Option {
	return func(o *Options) {
		o.upOnly = true
	}
}

func WithOpenOnly() Option {
	return func(o *Options) {
		o.openOnly = true
	}
}

func WithIPv4Only() Option {
	return func(o *Options) {
		o.ipv4Only = true
	}
}

func WithIPv6Only() Option {
	return func(o *Options) {
		o.ipv6Only = true
	}
}

func WithProtocols(protos ...string) Option {
	return func(o *Options) {
		if len(protos) == 0 {
			return
		}
		if o.protocols == nil {
			o.protocols = make(map[string]struct{})
		}
		for _, p := range protos {
			p = strings.ToLower(strings.TrimSpace(p))
			if p != "" {
				o.protocols[p] = struct{}{}
			}
		}
	}
}

func WithIncludeCIDRs(prefixes []netip.Prefix) Option {
	return func(o *Options) {
		o.includeCIDRs = append(o.includeCIDRs, prefixes...)
	}
}

func WithExcludeCIDRs(prefixes []netip.Prefix) Option {
	return func(o *Options) {
		o.excludeCIDRs = append(o.excludeCIDRs, prefixes...)
	}
}

func WithIncludePorts(ports []int) Option {
	return func(o *Options) {
		if len(ports) == 0 {
			return
		}
		if o.includePorts == nil {
			o.includePorts = make(map[uint16]struct{})
		}
		for _, p := range ports {
			if p >= 0 && p <= 65535 {
				o.includePorts[uint16(p)] = struct{}{}
			}
		}
	}
}

func WithExcludePorts(ports []int) Option {
	return func(o *Options) {
		if len(ports) == 0 {
			return
		}
		if o.excludePorts == nil {
			o.excludePorts = make(map[uint16]struct{})
		}
		for _, p := range ports {
			if p >= 0 && p <= 65535 {
				o.excludePorts[uint16(p)] = struct{}{}
			}
		}
	}
}

func WithNoTCPWrapped() Option {
	return func(o *Options) {
		o.noTCPWrapped = true
	}
}

func WithIncludeHosts(patterns []string) Option {
	return func(o *Options) {
		for _, p := range patterns {
			if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
				o.includeHosts = append(o.includeHosts, t)
			}
		}
	}
}

func WithExcludeHosts(patterns []string) Option {
	return func(o *Options) {
		for _, p := range patterns {
			if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
				o.excludeHosts = append(o.excludeHosts, t)
			}
		}
	}
}

func WithServices(patterns []string) Option {
	return func(o *Options) {
		for _, p := range patterns {
			if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
				o.services = append(o.services, t)
			}
		}
	}
}

func WithScripts(patterns []string) Option {
	return func(o *Options) {
		for _, p := range patterns {
			if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
				o.scripts = append(o.scripts, t)
			}
		}
	}
}

// ParseCIDRList parses CIDR prefixes or single IP addresses (auto-converted to /32 or /128).
func ParseCIDRList(values []string) ([]netip.Prefix, error) {
	if len(values) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, raw := range values {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
			}
			prefixes = append(prefixes, pfx.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid IP or CIDR %q: %w", s, err)
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}
