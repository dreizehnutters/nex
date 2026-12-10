package nmap

import (
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/analog-substance/nex/pkg/dns_guard_rail"
	"github.com/analog-substance/util/set"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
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
)

type View struct {
	run          *Run
	filter       func(hostnames []string, ips []string) bool
	hosts        []*Host
	excludePorts []int
	includePorts []int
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

		hostHasOpenPorts := hasOpenPorts(h)

		if options&ViewAliveHosts != 0 && !strings.EqualFold(h.Status.State, "up") && !hostHasOpenPorts {
			continue
		}

		if options&ViewOpenPorts != 0 && !hostHasOpenPorts {
			continue
		}

		if len(v.excludePorts) > 0 && v.hostOnlyHasExcludedPorts(h) {
			continue
		}

		if len(v.includePorts) > 0 && !portsContains(h.PortList(), v.includePorts, options&ViewOpenPorts != 0) {
			continue
		}

		returnHosts = append(returnHosts, h)
	}

	return returnHosts
}

func (v *View) hostOnlyHasExcludedPorts(host *Host) bool {
	ports := host.PortList()
	if len(ports) == 0 {
		return false
	}

	hasOpenExcludedPort := false
	for _, port := range ports {
		if port.IsOpen() {
			portID := int(port.ID)
			if !slices.Contains(v.excludePorts, portID) {
				return false
			}
			hasOpenExcludedPort = true
		}
	}

	return hasOpenExcludedPort
}

func portsContains(hostPorts []Port, portsToCheck []int, openOnly bool) bool {
	for _, hp := range hostPorts {
		if openOnly && !hp.IsOpen() {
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
		hasOther  bool
	}

	var rows []tableRow
	anyOther := false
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
			if !portIsOpen(&p) {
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

		if ignoreTCPWrapped && hadOpenPorts && len(tcp) == 0 && len(udp) == 0 && len(other) == 0 {
			continue
		}

		sort.Ints(tcp)
		sort.Ints(udp)
		sort.Strings(other)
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
			hasOther:  len(other) > 0,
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
