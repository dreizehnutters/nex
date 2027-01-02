package nmap

import (
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/analog-substance/util/set"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
	"github.com/dreizehnutters/nex/pkg/dns_guard_rail"
)

type ViewOptions int32

const (
	ViewPrivate = 1 << iota
	ViewPublic
	ViewAliveHosts
	ViewOpenPorts
	ListIPs
	ListHostnames
	IgnoreTCPWrapped
	IncludeFiltered
	MatchScriptOutput
	NoPorts
)

func portMatchesState(p *Port, options ViewOptions) bool {
	if options&IncludeFiltered != 0 {
		return p.IsOpen()
	}
	return p.IsStrictlyOpen()
}

func hostHasMatchingOpenPorts(h *Host, options ViewOptions) bool {
	for _, p := range h.PortList() {
		if portMatchesState(&p, options) {
			return true
		}
	}
	return false
}

type View struct {
	run          *Run
	filter       func(hostnames []string, ips []string) bool
	hosts        []*Host
	excludePorts []int
	includePorts []int
	protocols    map[string]struct{}
}

func NewNmapView(run *Run) *View {
	return &View{
		run:          run,
		filter:       defaultFilter,
		excludePorts: []int{},
		includePorts: []int{},
	}
}

func defaultFilter(hostnames []string, ips []string) bool {
	return true
}

func (v *View) SetFilter(filter func(hostnames []string, ips []string) bool) {
	v.filter = filter
	v.hosts = nil
}

func (v *View) SetExcludePorts(ports []int) {
	v.excludePorts = ports
}

func (v *View) SetIncludePorts(ports []int) {
	v.includePorts = ports
}

func (v *View) SetProtocols(protos []string) {
	if len(protos) == 0 {
		v.protocols = nil
		return
	}
	m := make(map[string]struct{}, len(protos))
	for _, p := range protos {
		if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
			m[t] = struct{}{}
		}
	}
	v.protocols = m
}

func (v *View) allowsProtocol(proto string) bool {
	if len(v.protocols) == 0 {
		return true
	}
	_, ok := v.protocols[strings.ToLower(strings.TrimSpace(proto))]
	return ok
}

func (v *View) GetHosts() []*Host {
	if v.hosts == nil {
		v.hosts = []*Host{}
		for i := range v.run.Hosts {
			host := &v.run.Hosts[i]
			if v.filter != nil {
				var hostnames []string
				var ips []string

				for _, ip := range host.IPAddresses() {
					ips = append(ips, ip.String())
				}
				for _, hostname := range host.HostnameList() {
					hostnames = append(hostnames, hostname.Name)
				}

				if v.filter(hostnames, ips) {
					v.hosts = append(v.hosts, host)
				}
			}
		}
	}

	return v.hosts
}

func formatHostForURL(ip netip.Addr) string {
	if ip.Is6() {
		return "[" + ip.String() + "]"
	}
	return ip.String()
}

func isPrivateIP(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback()
}

func (v *View) GetURLs(prefix string, options ViewOptions) []string {
	urlSet := set.NewStringSet()
	httpProtocolRe := regexp.MustCompile(`^https?`)

	for _, host := range v.GetHostsWithOptions(options) {
		for _, port := range host.PortList() {
			if slices.Contains(v.excludePorts, int(port.ID)) {
				continue
			}

			if len(v.includePorts) > 0 && !slices.Contains(v.includePorts, int(port.ID)) {
				continue
			}

			if strings.EqualFold(port.ServiceName(), "tcpwrapped") {
				continue
			}

			if !port.IsStrictlyOpen() || !strings.EqualFold(port.Protocol, "tcp") {
				continue
			}

			proto := port.ServiceName()

			if port.ID == 443 {
				proto = "https"
			} else if port.ID == 80 {
				proto = "http"
			} else if port.Service != nil && strings.EqualFold(port.Service.Tunnel, "ssl") && strings.HasPrefix(proto, "http") {
				proto = "https"
			} else if httpProtocolRe.MatchString(proto) {
				proto = httpProtocolRe.FindString(proto)
			}

			urlPort := fmt.Sprintf(":%d", port.ID)
			if proto == "http" && port.ID == 80 || proto == "https" && port.ID == 443 {
				urlPort = ""
			}

			if !strings.HasPrefix(proto, prefix) {
				continue
			}

			isCDN := false
			for _, hostname := range host.HostnameList() {
				if dns_guard_rail.IsCDN(hostname.Name) {
					isCDN = true
					break
				}
			}

			if proto == "" {
				bytes, err := json.Marshal(port)
				if err == nil {
					log.Println("empty protocol", string(bytes))
				}
			} else {
				proto = fmt.Sprintf("%s://", proto)
			}

			if !isCDN {
				for _, ip := range host.IPAddresses() {
					urlSet.Add(fmt.Sprintf("%s%s%s", proto, formatHostForURL(ip), urlPort))
				}
			}

			if strings.HasPrefix(proto, "http") {
				for _, hostname := range host.HostnameList() {
					if !dns_guard_rail.ShouldInvestigateMore(hostname.Name) {
						continue
					}

					urlSet.Add(fmt.Sprintf("%s%s%s", proto, hostname.Name, urlPort))
				}
			}
		}
	}

	urls := urlSet.StringSlice()
	sort.Strings(urls)
	return urls
}

func (v *View) GetHostsWithOptions(options ViewOptions) []*Host {
	hosts := v.GetHosts()
	returnHosts := []*Host{}
	for _, h := range hosts {
		hasPrivateIPs := false
		hasPublicIPs := false

		for _, ip := range h.IPAddresses() {
			if isPrivateIP(ip) {
				hasPrivateIPs = true
			} else {
				hasPublicIPs = true
			}
		}

		if options&ViewPrivate != 0 && !hasPrivateIPs {
			continue
		}

		if options&ViewPublic != 0 && !hasPublicIPs {
			continue
		}

		hostHasOpenPorts := hostHasMatchingOpenPorts(h, options)

		if options&ViewAliveHosts != 0 && !strings.EqualFold(h.Status.State, "up") && !hostHasOpenPorts {
			continue
		}

		if options&ViewOpenPorts != 0 && !hostHasOpenPorts {
			continue
		}

		if len(v.excludePorts) > 0 && v.hostOnlyHasExcludedPorts(h, options) {
			continue
		}

		if len(v.includePorts) > 0 && !portsContains(h.PortList(), v.includePorts, options&ViewOpenPorts != 0, options) {
			continue
		}

		returnHosts = append(returnHosts, h)
	}

	return returnHosts
}

func (v *View) hostOnlyHasExcludedPorts(host *Host, options ViewOptions) bool {
	ports := host.PortList()
	if len(ports) == 0 {
		return false
	}

	hasOpenExcludedPort := false
	for _, port := range ports {
		if portMatchesState(&port, options) {
			portID := int(port.ID)
			if !slices.Contains(v.excludePorts, portID) {
				return false
			}
			hasOpenExcludedPort = true
		}
	}

	return hasOpenExcludedPort
}

func portsContains(hostPorts []Port, portsToCheck []int, openOnly bool, options ViewOptions) bool {
	for _, hp := range hostPorts {
		if openOnly && !portMatchesState(&hp, options) {
			continue
		}
		for _, port := range portsToCheck {
			if int(hp.ID) == port {
				return true
			}
		}
	}
	return false
}

func (v *View) PrintJSON(options ViewOptions) error {
	hosts := v.GetHostsWithOptions(options)
	output, err := json.MarshalIndent(hosts, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(output))
	return nil
}

func (v *View) PrintList(options ViewOptions) {
	hosts := map[string]bool{}
	for _, h := range v.GetHostsWithOptions(options) {
		if options&ListIPs != 0 {
			for _, ip := range h.IPAddresses() {
				hosts[ip.String()] = true
			}
		}

		if options&ListHostnames != 0 {
			for _, hostname := range h.HostnameList() {
				hosts[hostname.Name] = true
			}
		}
	}

	var hostSlice []string
	for host := range hosts {
		hostSlice = append(hostSlice, host)
	}
	sort.Strings(hostSlice)
	if len(hostSlice) > 0 {
		fmt.Println(strings.Join(hostSlice, "\n"))
	}
}

func (v *View) PrintTable(sortByArg string, options ViewOptions) {
	re := lipgloss.NewRenderer(os.Stdout)
	baseStyle := re.NewStyle().Padding(0, 1)
	headerStyle := baseStyle.Foreground(lipgloss.Color("252")).Bold(true)

	CapitalizeHeaders := func(data []string) []string {
		out := make([]string, len(data))
		for i := range data {
			out[i] = strings.ToUpper(data[i])
		}
		return out
	}

	ignoreTCPWrapped := options&IgnoreTCPWrapped != 0
	portColumnWidth := 50

	type tableRow struct {
		primaryIP netip.Addr
		hasIP     bool
		ipStr     string
		hostStr   string
		tcpStr    string
		udpStr    string
		otherStr  string
	}

	var rows []tableRow
	anyOther := false
	allTCPSet := make(map[int]struct{})
	allUDPSet := make(map[int]struct{})
	allOtherSet := make(map[string]struct{})
	for _, h := range v.GetHostsWithOptions(options) {
		ips := h.IPAddresses()
		sort.Slice(ips, func(i, j int) bool {
			return CompareAddr(ips[i], ips[j]) < 0
		})
		ipAddrs := make([]string, 0, len(ips))
		for _, ip := range ips {
			ipAddrs = append(ipAddrs, ip.String())
		}

		var hostnames []string
		for _, hostname := range h.HostnameList() {
			hostnames = append(hostnames, hostname.Name)
		}
		sort.Strings(hostnames)

		var tcp []int
		var udp []int
		var other []string
		hadOpenPorts := false
		for _, p := range h.PortList() {
			if !portMatchesState(&p, options) {
				continue
			}
			if !v.allowsProtocol(p.Protocol) {
				continue
			}
			hadOpenPorts = true
			port := int(p.ID)

			if slices.Contains(v.excludePorts, port) {
				continue
			}
			if len(v.includePorts) > 0 && !slices.Contains(v.includePorts, port) {
				continue
			}

			switch strings.ToLower(p.Protocol) {
			case "tcp":
				if !ignoreTCPWrapped || !strings.EqualFold(p.ServiceName(), "tcpwrapped") {
					tcp = append(tcp, port)
				}
			case "udp":
				udp = append(udp, port)
			default:
				other = append(other, fmt.Sprintf("%s/%d", strings.ToLower(p.Protocol), port))
			}
		}

		if len(v.protocols) > 0 && len(tcp) == 0 && len(udp) == 0 && len(other) == 0 {
			continue
		}
		if ignoreTCPWrapped && hadOpenPorts && len(tcp) == 0 && len(udp) == 0 && len(other) == 0 {
			continue
		}

		sort.Ints(tcp)
		sort.Ints(udp)
		sort.Strings(other)
		for _, port := range tcp {
			allTCPSet[port] = struct{}{}
		}
		for _, port := range udp {
			allUDPSet[port] = struct{}{}
		}
		for _, op := range other {
			allOtherSet[op] = struct{}{}
		}
		if len(other) > 0 {
			anyOther = true
		}

		var primIP netip.Addr
		hasIP := len(ips) > 0
		if hasIP {
			primIP = ips[0]
		}

		rows = append(rows, tableRow{
			primaryIP: primIP,
			hasIP:     hasIP,
			ipStr:     strings.Join(ipAddrs, "\n"),
			hostStr:   strings.Join(hostnames, "\n"),
			tcpStr:    wrapPorts(tcp, portColumnWidth),
			udpStr:    wrapPorts(udp, portColumnWidth),
			otherStr:  strings.Join(other, ","),
		})
	}

	headers := []string{"IP", "Hostnames", "TCP", "UDP"}
	if anyOther {
		headers = append(headers, "Other")
	}

	parts := strings.Split(sortByArg, ";")
	sortColumnName := strings.TrimSpace(parts[0])
	sortAsc := true
	if len(parts) > 1 && strings.EqualFold(strings.TrimSpace(parts[1]), "dsc") {
		sortAsc = false
	}
	sortColumnIndex := 0
	for i, col := range headers {
		if strings.EqualFold(col, sortColumnName) {
			sortColumnIndex = i
			break
		}
	}

	cellVal := func(r tableRow, idx int) string {
		switch idx {
		case 0:
			return r.ipStr
		case 1:
			return r.hostStr
		case 2:
			return r.tcpStr
		case 3:
			return r.udpStr
		case 4:
			return r.otherStr
		default:
			return r.ipStr
		}
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if sortColumnIndex == 0 && rows[i].hasIP && rows[j].hasIP {
			cmp := CompareAddr(rows[i].primaryIP, rows[j].primaryIP)
			if sortAsc {
				return cmp < 0
			}
			return cmp > 0
		}
		a, b := cellVal(rows[i], sortColumnIndex), cellVal(rows[j], sortColumnIndex)
		if sortAsc {
			return a < b
		}
		return a > b
	})

	data := make([][]string, 0, len(rows))
	for _, r := range rows {
		row := []string{r.ipStr, r.hostStr, r.tcpStr, r.udpStr}
		if anyOther {
			row = append(row, r.otherStr)
		}
		data = append(data, row)
	}

	ct := table.New().
		Border(lipgloss.NormalBorder()).
		BorderStyle(re.NewStyle().Foreground(lipgloss.Color("238"))).
		Headers(CapitalizeHeaders(headers)...).
		Rows(data...).
		StyleFunc(func(row, col int) lipgloss.Style {
			if row == 0 {
				return headerStyle
			}

			even := row%2 == 0
			if even {
				return baseStyle.Foreground(lipgloss.Color("245"))
			}
			return baseStyle.Foreground(lipgloss.Color("252"))
		})

	fmt.Println(ct)

	if summary := formatOpenPortsSummary(allTCPSet, allUDPSet, allOtherSet); summary != "" {
		fmt.Println(summary)
	}
}

func formatOpenPortsSummary(tcpSet, udpSet map[int]struct{}, otherSet map[string]struct{}) string {
	var lines []string
	if len(tcpSet) > 0 {
		ports := make([]int, 0, len(tcpSet))
		for p := range tcpSet {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		lines = append(lines, "Open TCP ports: "+joinInts(ports, ","))
	}
	if len(udpSet) > 0 {
		ports := make([]int, 0, len(udpSet))
		for p := range udpSet {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		lines = append(lines, "Open UDP ports: "+joinInts(ports, ","))
	}
	if len(otherSet) > 0 {
		ports := make([]string, 0, len(otherSet))
		for p := range otherSet {
			ports = append(ports, p)
		}
		sort.Strings(ports)
		lines = append(lines, "Open Other ports: "+strings.Join(ports, ","))
	}
	return strings.Join(lines, "\n")
}

func joinInts(nums []int, sep string) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = fmt.Sprint(n)
	}
	return strings.Join(parts, sep)
}

// GetOpenPortsString returns all unique open ports matching the view filters as a
// comma-separated string ready for nmap -p. When multiple protocols are present
// (e.g., TCP and UDP without a protocol filter), Nmap's T:/U:/S: prefixes are used.
func (v *View) GetOpenPortsString(options ViewOptions) string {
	ignoreTCPWrapped := options&IgnoreTCPWrapped != 0
	tcpSet := make(map[int]struct{})
	udpSet := make(map[int]struct{})
	sctpSet := make(map[int]struct{})
	otherSet := make(map[int]struct{})

	for _, h := range v.GetHostsWithOptions(options) {
		for _, p := range h.PortList() {
			if !portMatchesState(&p, options) || !v.allowsProtocol(p.Protocol) {
				continue
			}
			port := int(p.ID)
			if slices.Contains(v.excludePorts, port) {
				continue
			}
			if len(v.includePorts) > 0 && !slices.Contains(v.includePorts, port) {
				continue
			}
			proto := strings.ToLower(p.Protocol)
			if proto == "tcp" && ignoreTCPWrapped && strings.EqualFold(p.ServiceName(), "tcpwrapped") {
				continue
			}
			switch proto {
			case "tcp":
				tcpSet[port] = struct{}{}
			case "udp":
				udpSet[port] = struct{}{}
			case "sctp":
				sctpSet[port] = struct{}{}
			default:
				otherSet[port] = struct{}{}
			}
		}
	}

	toSorted := func(m map[int]struct{}) []int {
		out := make([]int, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Ints(out)
		return out
	}

	tcp := toSorted(tcpSet)
	udp := toSorted(udpSet)
	sctp := toSorted(sctpSet)
	other := toSorted(otherSet)

	activeCount := 0
	for _, s := range [][]int{tcp, udp, sctp, other} {
		if len(s) > 0 {
			activeCount++
		}
	}
	if activeCount == 0 {
		return ""
	}
	if activeCount == 1 {
		for _, s := range [][]int{tcp, udp, sctp, other} {
			if len(s) > 0 {
				return joinInts(s, ",")
			}
		}
	}

	var parts []string
	if len(tcp) > 0 {
		parts = append(parts, "T:"+joinInts(tcp, ","))
	}
	if len(udp) > 0 {
		parts = append(parts, "U:"+joinInts(udp, ","))
	}
	if len(sctp) > 0 {
		parts = append(parts, "S:"+joinInts(sctp, ","))
	}
	if len(other) > 0 {
		parts = append(parts, joinInts(other, ","))
	}
	return strings.Join(parts, ",")
}

// PrintPortsOnly prints the comma-separated open ports string to stdout (nothing if empty).
func (v *View) PrintPortsOnly(options ViewOptions) {
	if out := v.GetOpenPortsString(options); out != "" {
		fmt.Println(out)
	}
}

// PortSummary holds a single row of the --by-port grouped view.
type PortSummary struct {
	Port     uint16
	Protocol string
	Services []string
	Hosts    []netip.Addr
}

// GetPortSummaries groups open ports across all filtered hosts by (protocol, portid).
func (v *View) GetPortSummaries(options ViewOptions) []PortSummary {
	ignoreTCPWrapped := options&IgnoreTCPWrapped != 0
	type agg struct {
		proto    string
		port     uint16
		services map[string]struct{}
		hosts    map[netip.Addr]struct{}
	}
	byKey := make(map[portKey]*agg)

	for _, h := range v.GetHostsWithOptions(options) {
		ip, _, hasIP := h.PrimaryIP()
		if !hasIP {
			continue
		}
		for _, p := range h.PortList() {
			if !portMatchesState(&p, options) || !v.allowsProtocol(p.Protocol) {
				continue
			}
			port := int(p.ID)
			if slices.Contains(v.excludePorts, port) {
				continue
			}
			if len(v.includePorts) > 0 && !slices.Contains(v.includePorts, port) {
				continue
			}
			proto := strings.ToLower(strings.TrimSpace(p.Protocol))
			if proto == "" {
				proto = "tcp"
			}
			if proto == "tcp" && ignoreTCPWrapped && strings.EqualFold(p.ServiceName(), "tcpwrapped") {
				continue
			}

			k := portKey{proto: proto, id: p.ID}
			entry, ok := byKey[k]
			if !ok {
				entry = &agg{
					proto:    proto,
					port:     p.ID,
					services: make(map[string]struct{}),
					hosts:    make(map[netip.Addr]struct{}),
				}
				byKey[k] = entry
			}
			entry.hosts[ip] = struct{}{}
			if svc := strings.TrimSpace(p.ServiceName()); svc != "" {
				if p.Service != nil && strings.EqualFold(p.Service.Tunnel, "ssl") && strings.HasPrefix(svc, "http") {
					svc = "https"
				}
				entry.services[svc] = struct{}{}
			}
		}
	}

	summaries := make([]PortSummary, 0, len(byKey))
	for _, entry := range byKey {
		svcs := make([]string, 0, len(entry.services))
		for s := range entry.services {
			svcs = append(svcs, s)
		}
		sort.Strings(svcs)

		hosts := make([]netip.Addr, 0, len(entry.hosts))
		for ip := range entry.hosts {
			hosts = append(hosts, ip)
		}
		sort.Slice(hosts, func(i, j int) bool {
			return CompareAddr(hosts[i], hosts[j]) < 0
		})

		summaries = append(summaries, PortSummary{
			Port:     entry.port,
			Protocol: entry.proto,
			Services: svcs,
			Hosts:    hosts,
		})
	}
	return summaries
}

// PrintByPortTable renders a port/service-grouped summary table (PORT | PROTO | SERVICE | COUNT | HOSTS).
func (v *View) PrintByPortTable(sortByArg string, options ViewOptions) {
	summaries := v.GetPortSummaries(options)

	parts := strings.Split(sortByArg, ";")
	sortCol := strings.ToLower(strings.TrimSpace(parts[0]))
	sortAsc := true
	if len(parts) > 1 && strings.EqualFold(strings.TrimSpace(parts[1]), "dsc") {
		sortAsc = false
	}

	sort.SliceStable(summaries, func(i, j int) bool {
		a, b := summaries[i], summaries[j]
		var cmp int
		switch sortCol {
		case "port":
			if a.Port != b.Port {
				if a.Port < b.Port {
					cmp = -1
				} else {
					cmp = 1
				}
			} else {
				cmp = ProtocolOrder(a.Protocol) - ProtocolOrder(b.Protocol)
			}
		case "proto", "protocol":
			cmp = ProtocolOrder(a.Protocol) - ProtocolOrder(b.Protocol)
			if cmp == 0 && a.Port != b.Port {
				if a.Port < b.Port {
					cmp = -1
				} else {
					cmp = 1
				}
			}
		case "service":
			sa, sb := strings.Join(a.Services, ","), strings.Join(b.Services, ",")
			cmp = strings.Compare(sa, sb)
		case "count":
			if len(a.Hosts) != len(b.Hosts) {
				if len(a.Hosts) < len(b.Hosts) {
					cmp = -1
				} else {
					cmp = 1
				}
			}
		default:
			if len(a.Hosts) != len(b.Hosts) {
				if len(a.Hosts) < len(b.Hosts) {
					cmp = -1
				} else {
					cmp = 1
				}
			}
		}
		if cmp == 0 {
			if po := ProtocolOrder(a.Protocol) - ProtocolOrder(b.Protocol); po != 0 {
				return po < 0
			}
			return a.Port < b.Port
		}
		if sortAsc {
			return cmp < 0
		}
		return cmp > 0
	})

	re := lipgloss.NewRenderer(os.Stdout)
	baseStyle := re.NewStyle().Padding(0, 1)
	headerStyle := baseStyle.Foreground(lipgloss.Color("252")).Bold(true)

	allTCPSet := make(map[int]struct{})
	allUDPSet := make(map[int]struct{})
	allOtherSet := make(map[string]struct{})

	rows := make([][]string, 0, len(summaries))
	for _, s := range summaries {
		switch s.Protocol {
		case "tcp":
			allTCPSet[int(s.Port)] = struct{}{}
		case "udp":
			allUDPSet[int(s.Port)] = struct{}{}
		default:
			allOtherSet[fmt.Sprintf("%s/%d", s.Protocol, s.Port)] = struct{}{}
		}
		hostStrs := make([]string, len(s.Hosts))
		for i, ip := range s.Hosts {
			hostStrs[i] = ip.String()
		}
		rows = append(rows, []string{
			fmt.Sprint(s.Port),
			strings.ToUpper(s.Protocol),
			strings.Join(s.Services, ","),
			fmt.Sprint(len(s.Hosts)),
			wrapStrings(hostStrs, 60),
		})
	}

	ct := table.New().
		Border(lipgloss.NormalBorder()).
		BorderStyle(re.NewStyle().Foreground(lipgloss.Color("238"))).
		Headers("PORT", "PROTO", "SERVICE", "COUNT", "HOSTS").
		Rows(rows...).
		StyleFunc(func(row, col int) lipgloss.Style {
			if row == 0 {
				return headerStyle
			}
			if row%2 == 0 {
				return baseStyle.Foreground(lipgloss.Color("245"))
			}
			return baseStyle.Foreground(lipgloss.Color("252"))
		})

	fmt.Println(ct)

	if summary := formatOpenPortsSummary(allTCPSet, allUDPSet, allOtherSet); summary != "" {
		fmt.Println(summary)
	}
}

func wrapStrings(items []string, maxWidth int) string {
	var lines []string
	for _, item := range items {
		if len(lines) == 0 {
			lines = append(lines, item)
			continue
		}
		cur := len(lines) - 1
		next := ", " + item
		if len(lines[cur])+len(next) <= maxWidth {
			lines[cur] += next
		} else {
			lines = append(lines, item)
		}
	}
	return strings.Join(lines, "\n")
}

// GetSockets returns deduplicated, deterministically sorted sockets for strictly open
// ports matching any of the provided service/script patterns (or "*" / "all" for all).
//
// Host selection rules:
//   - Default (neither ListIPs nor includeHostnames/ListHostnames set): emits hostname:port
//     when a host has hostname(s), falling back to ip:port ([ipv6]:port) only if none exist.
//   - ListIPs only (--ips): forces ip:port ([ipv6]:port), ignoring hostnames.
//   - includeHostnames/ListHostnames only (--hostnames): emits hostname:port only.
//   - Both ListIPs and includeHostnames/ListHostnames (--ips --hostnames): emits both.
//
// When NoPorts is set (--no-ports), :port and IPv6 brackets are omitted so bare
// hostnames/IPs are emitted (ready for tools like NetExec or nmap -iL).
func (v *View) GetSockets(patterns []string, includeHostnames bool, options ViewOptions) []string {
	ignoreTCPWrapped := options&IgnoreTCPWrapped != 0
	matchOutput := options&MatchScriptOutput != 0
	forceIPs := options&ListIPs != 0
	forceHostnames := includeHostnames || options&ListHostnames != 0
	noPorts := options&NoPorts != 0

	normPatterns := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
			normPatterns = append(normPatterns, t)
		}
	}
	if len(normPatterns) == 0 {
		normPatterns = []string{"*"}
	}

	type ipSocket struct {
		ip   netip.Addr
		port uint16
	}
	type hostSocket struct {
		host string
		port uint16
	}

	ipSet := make(map[ipSocket]struct{})
	bareIPSet := make(map[netip.Addr]struct{})
	hostSet := make(map[hostSocket]struct{})
	bareHostSet := make(map[string]struct{})

	for _, h := range v.GetHostsWithOptions(options) {
		ips := h.IPAddresses()
		var names []string
		for _, hn := range h.HostnameList() {
			if name := strings.TrimSpace(hn.Name); name != "" {
				names = append(names, name)
			}
		}

		emitNames := forceHostnames || (!forceIPs && len(names) > 0)
		emitIPs := forceIPs || (!forceHostnames && len(names) == 0)

		for _, p := range h.PortList() {
			if !p.IsStrictlyOpen() || !v.allowsProtocol(p.Protocol) {
				continue
			}
			port := int(p.ID)
			if slices.Contains(v.excludePorts, port) {
				continue
			}
			if len(v.includePorts) > 0 && !slices.Contains(v.includePorts, port) {
				continue
			}
			if ignoreTCPWrapped && strings.EqualFold(p.ServiceName(), "tcpwrapped") {
				continue
			}
			if !portMatchesSocketPatterns(p, normPatterns, matchOutput) {
				continue
			}

			if emitIPs {
				for _, ip := range ips {
					if noPorts {
						bareIPSet[ip] = struct{}{}
					} else {
						ipSet[ipSocket{ip: ip, port: p.ID}] = struct{}{}
					}
				}
			}
			if emitNames {
				for _, name := range names {
					if noPorts {
						bareHostSet[name] = struct{}{}
					} else {
						hostSet[hostSocket{host: name, port: p.ID}] = struct{}{}
					}
				}
			}
		}
	}

	if noPorts {
		bareHosts := make([]string, 0, len(bareHostSet))
		for hn := range bareHostSet {
			bareHosts = append(bareHosts, hn)
		}
		sort.Strings(bareHosts)

		bareIPs := make([]netip.Addr, 0, len(bareIPSet))
		for ip := range bareIPSet {
			bareIPs = append(bareIPs, ip)
		}
		sort.Slice(bareIPs, func(i, j int) bool {
			return CompareAddr(bareIPs[i], bareIPs[j]) < 0
		})

		out := make([]string, 0, len(bareHosts)+len(bareIPs))
		out = append(out, bareHosts...)
		for _, ip := range bareIPs {
			out = append(out, ip.String())
		}
		return out
	}

	hostList := make([]hostSocket, 0, len(hostSet))
	for s := range hostSet {
		hostList = append(hostList, s)
	}
	sort.Slice(hostList, func(i, j int) bool {
		if hostList[i].host != hostList[j].host {
			return hostList[i].host < hostList[j].host
		}
		return hostList[i].port < hostList[j].port
	})

	ipList := make([]ipSocket, 0, len(ipSet))
	for s := range ipSet {
		ipList = append(ipList, s)
	}
	sort.Slice(ipList, func(i, j int) bool {
		if cmp := CompareAddr(ipList[i].ip, ipList[j].ip); cmp != 0 {
			return cmp < 0
		}
		return ipList[i].port < ipList[j].port
	})

	out := make([]string, 0, len(hostList)+len(ipList))
	for _, s := range hostList {
		out = append(out, fmt.Sprintf("%s:%d", s.host, s.port))
	}
	for _, s := range ipList {
		out = append(out, fmt.Sprintf("%s:%d", formatHostForURL(s.ip), s.port))
	}
	return out
}

func portMatchesSocketPatterns(p Port, patterns []string, matchOutput bool) bool {
	for _, pat := range patterns {
		if pat == "*" || pat == "all" {
			return true
		}
		if portMatchesOneSocketPattern(p, pat, matchOutput) {
			return true
		}
	}
	return false
}

func portMatchesOneSocketPattern(p Port, pat string, matchOutput bool) bool {
	var values []string
	var svcName string
	var tunnel string
	if p.Service != nil {
		svcName = strings.ToLower(strings.TrimSpace(p.Service.Name))
		tunnel = strings.ToLower(strings.TrimSpace(p.Service.Tunnel))
		values = append(values,
			svcName,
			tunnel,
			strings.ToLower(strings.TrimSpace(p.Service.Product)),
			strings.ToLower(strings.TrimSpace(p.Service.ExtraInfo)),
		)
		for _, cpe := range p.Service.CPEs {
			values = append(values, strings.ToLower(strings.TrimSpace(cpe)))
		}
	}
	scriptIDs := make([]string, 0, len(p.Scripts))
	for _, sc := range p.Scripts {
		id := strings.ToLower(strings.TrimSpace(sc.ID))
		if id != "" {
			scriptIDs = append(scriptIDs, id)
			values = append(values, id)
		}
		if matchOutput {
			if out := strings.ToLower(strings.TrimSpace(sc.Output)); out != "" {
				values = append(values, out)
			}
		}
	}

	// Smart pentest aliases for common service families.
	switch pat {
	case "ssl", "tls":
		if tunnel == "ssl" {
			return true
		}
		switch svcName {
		case "https", "https-alt", "imaps", "pop3s", "smtps", "ldaps", "ftps", "ircs", "ssl":
			return true
		}
		for _, id := range scriptIDs {
			if strings.HasPrefix(id, "ssl-") || strings.HasPrefix(id, "tls-") {
				return true
			}
		}
	case "smb":
		if svcName == "microsoft-ds" || svcName == "netbios-ssn" {
			return true
		}
		for _, id := range scriptIDs {
			if strings.HasPrefix(id, "smb") {
				return true
			}
		}
	case "rdp":
		if svcName == "ms-wbt-server" {
			return true
		}
	}

	isGlob := strings.ContainsAny(pat, "*?[")
	for _, val := range values {
		if val == "" {
			continue
		}
		if isGlob {
			if ok, err := filepath.Match(pat, val); err == nil && ok {
				return true
			}
		} else if strings.Contains(val, pat) {
			return true
		}
	}
	return false
}

func wrapPorts(ports []int, portColumnWidth int) string {
	portLines := []string{}
	for _, port := range ports {
		portStr := fmt.Sprint(port)
		if len(portLines) == 0 {
			portLines = append(portLines, portStr)
			continue
		}
		currentLine := len(portLines) - 1
		next := "," + portStr
		if len(portLines[currentLine])+len(next) <= portColumnWidth {
			portLines[currentLine] += next
		} else {
			portLines = append(portLines, portStr)
		}
	}

	return strings.Join(portLines, "\n")
}
