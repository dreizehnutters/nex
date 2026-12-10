package nmap

import (
	"fmt"
	"log"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// FileMergeStat records host counts contributed by a single input XML file.
type FileMergeStat struct {
	Path      string
	Hosts     int
	UniqueIPs int
	UpHosts   int
	NoIPHosts int
	Skipped   bool
	Error     string
}

// MergeStats summarizes the inputs and merged output of a merge operation.
type MergeStats struct {
	FilesInput        int
	FilesMerged       int
	FilesSkipped      int
	FileStats         []FileMergeStat
	TotalHosts        int
	UpHosts           int
	DownHosts         int
	IPv4Hosts         int
	IPv6Hosts         int
	OpenTCPPorts      int
	OpenUDPPorts      int
	OpenOtherPorts    int
	TotalPorts        int
	PortScripts       int
	HostScripts       int
	DeduplicatedHosts int
	NoIPHosts         int
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

// String returns a concise human-readable summary of MergeStats,
// including per-file host counts when file metadata is available.
func (s MergeStats) String() string {
	otherPart := ""
	if s.OpenOtherPorts > 0 {
		otherPart = fmt.Sprintf(", %d other", s.OpenOtherPorts)
	}
	skippedPart := ""
	if s.FilesSkipped > 0 {
		skippedPart = fmt.Sprintf(" (%d skipped)", s.FilesSkipped)
	}
	hostNotes := ""
	if s.DeduplicatedHosts > 0 {
		hostNotes += fmt.Sprintf("; %d duplicate entries merged", s.DeduplicatedHosts)
	}
	if s.NoIPHosts > 0 {
		hostNotes += fmt.Sprintf("; %d without IP skipped", s.NoIPHosts)
	}
	var b strings.Builder
	fmt.Fprintf(&b,
		"Merged %d/%d files%s -> %s (%d up | %d IPv4, %d IPv6%s), %d open ports (%d TCP, %d UDP%s), %d scripts (%d port, %d host)",
		s.FilesMerged, s.FilesInput, skippedPart,
		pluralize(s.TotalHosts, "host", "hosts"),
		s.UpHosts, s.IPv4Hosts, s.IPv6Hosts, hostNotes,
		s.OpenTCPPorts+s.OpenUDPPorts+s.OpenOtherPorts,
		s.OpenTCPPorts, s.OpenUDPPorts, otherPart,
		s.PortScripts+s.HostScripts, s.PortScripts, s.HostScripts,
	)
	for _, fs := range s.FileStats {
		if fs.Skipped {
			fmt.Fprintf(&b, "\n  - %s: skipped (%s)", fs.Path, fs.Error)
			continue
		}
		details := []string{}
		if fs.UniqueIPs != fs.Hosts {
			details = append(details, fmt.Sprintf("%d unique IPs", fs.UniqueIPs))
		}
		details = append(details, fmt.Sprintf("%d up", fs.UpHosts))
		if fs.NoIPHosts > 0 {
			details = append(details, fmt.Sprintf("%d without IP", fs.NoIPHosts))
		}
		fmt.Fprintf(&b, "\n  - %s: %s (%s)", fs.Path, pluralize(fs.Hosts, "host", "hosts"), strings.Join(details, ", "))
	}
	return b.String()
}

type obsStamp struct {
	ts  int64
	seq int
}

func (a obsStamp) isNewerThan(b obsStamp) bool {
	if a.ts != b.ts {
		return a.ts > b.ts
	}
	return a.seq > b.seq
}

type portKey struct {
	proto string
	id    uint16
}

type scriptState struct {
	script Script
	stamp  obsStamp
}

type timedService struct {
	service *Service
	stamp   obsStamp
}

type macState struct {
	addr  Address
	stamp obsStamp
}

type extraPortState struct {
	ep    ExtraPort
	stamp obsStamp
}

type portAccumulator struct {
	proto      string
	id         uint16
	state      State
	stateStamp obsStamp
	owner      *Owner
	ownerStamp obsStamp
	services   []timedService
	scripts    map[string]scriptState
}

type hostAccumulator struct {
	primaryIP     netip.Addr
	addrType      string
	macs          map[string]macState // lowercased MAC -> macState
	extraIPs      map[netip.Addr]Address
	hostnames     map[string]Hostname // "name|type" -> Hostname
	status        Status
	statusStamp   obsStamp
	startTime     int64
	endTime       int64
	timedOut      string
	timedOutStamp obsStamp
	comment       string
	commentStamp  obsStamp

	ports      map[portKey]*portAccumulator
	extraPorts map[string]extraPortState

	osMatches      map[string]osMatchState
	osPortsUsed    map[string]PortUsed
	osFingerprints map[string]OSFingerprint

	uptime       *Uptime
	uptimeStamp  obsStamp
	distance     *Distance
	distStamp    obsStamp
	tcpSeq       *TCPSequence
	tcpSeqStamp  obsStamp
	ipidSeq      *IPIDSequence
	ipidSeqStamp obsStamp
	tcptsSeq     *TCPTSSequence
	tcptsStamp   obsStamp
	trace        *Trace
	traceStamp   obsStamp
	times        *Times
	timesStamp   obsStamp
	smurfs       map[string]Smurf
	hostScripts  map[string]scriptState
}

type osMatchState struct {
	match OSMatch
	stamp obsStamp
}

// MergeRuns merges parsed Nmap runs using maximum-information semantics
// (with newer scan winning on full parity) and applies optional filters.
func MergeRuns(runs []*Run, opts ...Option) (*Run, MergeStats, error) {
	options := &Options{}
	for _, o := range opts {
		o(options)
	}

	var stats MergeStats
	stats.FilesInput = len(runs)

	if len(runs) == 0 {
		return nil, stats, fmt.Errorf("no nmap runs provided")
	}

	hostsByIP := make(map[netip.Addr]*hostAccumulator)
	scanInfoSeen := make(map[string]struct{})
	var scanInfos []ScanInfo
	targetSeen := make(map[string]struct{})
	var targets []Target
	preScripts := make(map[string]scriptState)
	postScripts := make(map[string]scriptState)

	var (
		scanner          string
		version          string
		versionStamp     obsStamp
		xmlOutVersion    string
		xmlOutVerStamp   obsStamp
		profileName      string
		earliestStart    int64
		earliestStartStr string
		latestFinished   *Finished
		latestFinStamp   obsStamp
		verbose          *Verbose
		debugging        *Debugging
		argsList         []string
		argsSeen         = make(map[string]struct{})
		totalHostObs     int
	)

	for runIdx, run := range runs {
		if run == nil {
			stats.FilesSkipped++
			continue
		}
		stats.FilesMerged++
		runStamp := obsStamp{ts: run.Start, seq: runIdx}

		if scanner == "" && run.Scanner != "" {
			scanner = run.Scanner
		}
		if run.ProfileName != "" && profileName == "" {
			profileName = run.ProfileName
		}
		if run.Version != "" && (version == "" || runStamp.isNewerThan(versionStamp)) {
			version = run.Version
			versionStamp = runStamp
		}
		if run.XMLOutputVersion != "" && (xmlOutVersion == "" || runStamp.isNewerThan(xmlOutVerStamp)) {
			xmlOutVersion = run.XMLOutputVersion
			xmlOutVerStamp = runStamp
		}
		if run.Start > 0 && (earliestStart == 0 || run.Start < earliestStart) {
			earliestStart = run.Start
			earliestStartStr = run.StartStr
		}
		if run.RunStats != nil && run.RunStats.Finished != nil {
			fin := run.RunStats.Finished
			finStamp := obsStamp{ts: fin.Time, seq: runIdx}
			if latestFinished == nil || finStamp.isNewerThan(latestFinStamp) {
				cp := *fin
				latestFinished = &cp
				latestFinStamp = finStamp
			}
		}
		if run.Verbose != nil && (verbose == nil || run.Verbose.Level > verbose.Level) {
			cp := *run.Verbose
			verbose = &cp
		}
		if run.Debugging != nil && (debugging == nil || run.Debugging.Level > debugging.Level) {
			cp := *run.Debugging
			debugging = &cp
		}
		if run.Args != "" {
			if _, ok := argsSeen[run.Args]; !ok {
				argsSeen[run.Args] = struct{}{}
				argsList = append(argsList, run.Args)
			}
		}

		for _, si := range run.ScanInfo {
			key := strings.ToLower(si.Type) + "|" + strings.ToLower(si.Protocol) + "|" + si.ScanFlags + "|" + strconv.Itoa(si.NumServices) + "|" + si.Services
			if _, ok := scanInfoSeen[key]; !ok {
				scanInfoSeen[key] = struct{}{}
				scanInfos = append(scanInfos, si)
			}
		}

		for _, t := range run.Targets {
			key := t.Specification + "|" + t.Status + "|" + t.Reason
			if _, ok := targetSeen[key]; !ok {
				targetSeen[key] = struct{}{}
				targets = append(targets, t)
			}
		}

		if run.PreScripts != nil {
			for _, sc := range run.PreScripts.Scripts {
				mergeScriptInto(preScripts, sc, runStamp)
			}
		}
		if run.PostScripts != nil {
			for _, sc := range run.PostScripts.Scripts {
				mergeScriptInto(postScripts, sc, runStamp)
			}
		}

		for hostIdx := range run.Hosts {
			h := &run.Hosts[hostIdx]
			ip, addrType, ok := h.PrimaryIP()
			if !ok {
				stats.NoIPHosts++
				continue
			}
			totalHostObs++

			// Encode both run index and host index in seq for deterministic tie-breaking.
			seq := runIdx*1_000_000 + hostIdx
			hStamp := obsStamp{ts: h.EffectiveTimestamp(run.Start), seq: seq}

			acc, exists := hostsByIP[ip]
			if !exists {
				acc = newHostAccumulator(ip, addrType)
				hostsByIP[ip] = acc
			}
			acc.mergeFrom(h, hStamp)
		}
	}

	if stats.FilesMerged == 0 {
		return nil, stats, fmt.Errorf("no valid nmap files merged")
	}

	if scanner == "" {
		scanner = "nmap"
	}
	if xmlOutVersion == "" {
		xmlOutVersion = "1.05"
	}

	mergedArgs := ""
	switch len(argsList) {
	case 0:
		mergedArgs = fmt.Sprintf("nex merge (%d scans)", stats.FilesMerged)
	case 1:
		mergedArgs = argsList[0]
	default:
		mergedArgs = fmt.Sprintf("nex merge (%d scans): %s", stats.FilesMerged, strings.Join(argsList, " ; "))
	}

	// Sort scaninfo deterministically by protocol, type, numservices, services, scanflags.
	sort.Slice(scanInfos, func(i, j int) bool {
		pi, pj := ProtocolOrder(scanInfos[i].Protocol), ProtocolOrder(scanInfos[j].Protocol)
		if pi != pj {
			return pi < pj
		}
		if scanInfos[i].Protocol != scanInfos[j].Protocol {
			return scanInfos[i].Protocol < scanInfos[j].Protocol
		}
		if scanInfos[i].Type != scanInfos[j].Type {
			return scanInfos[i].Type < scanInfos[j].Type
		}
		if scanInfos[i].NumServices != scanInfos[j].NumServices {
			return scanInfos[i].NumServices < scanInfos[j].NumServices
		}
		if scanInfos[i].Services != scanInfos[j].Services {
			return scanInfos[i].Services < scanInfos[j].Services
		}
		return scanInfos[i].ScanFlags < scanInfos[j].ScanFlags
	})

	// Build and sort hosts deterministically: IPv4 ascending, then IPv6 ascending.
	sortedIPs := make([]netip.Addr, 0, len(hostsByIP))
	for ip := range hostsByIP {
		sortedIPs = append(sortedIPs, ip)
	}
	sort.Slice(sortedIPs, func(i, j int) bool {
		return CompareAddr(sortedIPs[i], sortedIPs[j]) < 0
	})

	hosts := make([]Host, 0, len(sortedIPs))
	for _, ip := range sortedIPs {
		h := hostsByIP[ip].build()
		filtered, keep := applyHostFilters(h, options)
		if !keep {
			continue
		}
		hosts = append(hosts, filtered)
	}

	merged := &Run{
		Scanner:          scanner,
		Args:             mergedArgs,
		Start:            earliestStart,
		StartStr:         earliestStartStr,
		Version:          version,
		ProfileName:      profileName,
		XMLOutputVersion: xmlOutVersion,
		ScanInfo:         scanInfos,
		Verbose:          verbose,
		Debugging:        debugging,
		Targets:          targets,
		Hosts:            hosts,
	}

	if len(preScripts) > 0 {
		merged.PreScripts = &ScriptGroup{Scripts: sortedScripts(preScripts)}
	}
	if len(postScripts) > 0 {
		merged.PostScripts = &ScriptGroup{Scripts: sortedScripts(postScripts)}
	}

	if latestFinished != nil {
		merged.RunStats = &RunStats{Finished: latestFinished}
	}
	merged.RecomputeRunStats()

	// Compute output stats.
	stats.DeduplicatedHosts = totalHostObs - len(hostsByIP)
	computeStatsFromRun(merged, &stats)

	return merged, stats, nil
}

// MergeFiles parses all given XML paths (skipping invalid files with a log warning)
// and merges them with maximum-information semantics.
func MergeFiles(paths []string, opts ...Option) (*Run, MergeStats, error) {
	if len(paths) == 0 {
		return nil, MergeStats{}, fmt.Errorf("no nmap files provided")
	}

	runs := make([]*Run, 0, len(paths))
	fileStats := make([]FileMergeStat, 0, len(paths))
	skipped := 0
	for _, path := range paths {
		displayPath := path
		if path == "-" {
			displayPath = "<stdin>"
		}
		run, err := ParseRunFile(path)
		if err != nil {
			log.Printf("[!] Skipping %s: %v", displayPath, err)
			skipped++
			fileStats = append(fileStats, FileMergeStat{
				Path:    displayPath,
				Skipped: true,
				Error:   err.Error(),
			})
			continue
		}
		upCount := 0
		noIPCount := 0
		uniqueIPs := make(map[netip.Addr]struct{}, len(run.Hosts))
		for i := range run.Hosts {
			h := &run.Hosts[i]
			if strings.EqualFold(h.Status.State, "up") {
				upCount++
			}
			if ip, _, ok := h.PrimaryIP(); ok {
				uniqueIPs[ip] = struct{}{}
			} else {
				noIPCount++
			}
		}
		fileStats = append(fileStats, FileMergeStat{
			Path:      displayPath,
			Hosts:     len(run.Hosts),
			UniqueIPs: len(uniqueIPs),
			UpHosts:   upCount,
			NoIPHosts: noIPCount,
		})
		runs = append(runs, run)
	}

	if len(runs) == 0 {
		return nil, MergeStats{FilesInput: len(paths), FilesSkipped: skipped, FileStats: fileStats}, fmt.Errorf("no valid nmap files merged")
	}

	merged, stats, err := MergeRuns(runs, opts...)
	if err != nil {
		return nil, stats, err
	}
	stats.FilesInput = len(paths)
	stats.FilesSkipped += skipped
	stats.FileStats = fileStats
	return merged, stats, nil
}

func computeStatsFromRun(run *Run, stats *MergeStats) {
	stats.TotalHosts = len(run.Hosts)
	for i := range run.Hosts {
		h := &run.Hosts[i]
		if strings.EqualFold(h.Status.State, "up") {
			stats.UpHosts++
		} else {
			stats.DownHosts++
		}
		if ip, _, ok := h.PrimaryIP(); ok {
			if ip.Is4() {
				stats.IPv4Hosts++
			} else {
				stats.IPv6Hosts++
			}
		}
		stats.HostScripts += len(h.HostScriptList())
		for _, p := range h.PortList() {
			stats.TotalPorts++
			stats.PortScripts += len(p.Scripts)
			if p.IsOpen() {
				switch strings.ToLower(p.Protocol) {
				case "tcp":
					stats.OpenTCPPorts++
				case "udp":
					stats.OpenUDPPorts++
				default:
					stats.OpenOtherPorts++
				}
			}
		}
	}
}

func newHostAccumulator(primaryIP netip.Addr, addrType string) *hostAccumulator {
	return &hostAccumulator{
		primaryIP:      primaryIP,
		addrType:       addrType,
		macs:           make(map[string]macState),
		extraIPs:       make(map[netip.Addr]Address),
		hostnames:      make(map[string]Hostname),
		ports:          make(map[portKey]*portAccumulator),
		extraPorts:     make(map[string]extraPortState),
		osMatches:      make(map[string]osMatchState),
		osPortsUsed:    make(map[string]PortUsed),
		osFingerprints: make(map[string]OSFingerprint),
		smurfs:         make(map[string]Smurf),
		hostScripts:    make(map[string]scriptState),
	}
}

func (a *hostAccumulator) mergeFrom(h *Host, stamp obsStamp) {
	// Addresses: primary canonical IP is fixed; collect MACs (preserving vendor with per-MAC recency) and any extra IPs.
	for _, addr := range h.Addresses {
		if addr.IsMAC() {
			key := strings.ToLower(strings.TrimSpace(addr.Addr))
			if key == "" {
				continue
			}
			existing, ok := a.macs[key]
			candAddr := Address{
				Addr:     strings.ToUpper(strings.TrimSpace(addr.Addr)),
				AddrType: "mac",
				Vendor:   strings.TrimSpace(addr.Vendor),
			}
			if !ok {
				a.macs[key] = macState{addr: candAddr, stamp: stamp}
			} else if candAddr.Vendor != "" {
				if existing.addr.Vendor == "" || stamp.isNewerThan(existing.stamp) {
					a.macs[key] = macState{addr: candAddr, stamp: stamp}
				}
			}
			continue
		}
		if parsed, err := netip.ParseAddr(strings.TrimSpace(addr.Addr)); err == nil {
			parsed = parsed.Unmap()
			if parsed != a.primaryIP {
				t := "ipv6"
				if parsed.Is4() {
					t = "ipv4"
				}
				a.extraIPs[parsed] = Address{Addr: parsed.String(), AddrType: t}
			}
		}
	}

	// Hostnames (deduplicated by lowercased name + type).
	for _, hn := range h.HostnameList() {
		name := strings.TrimSpace(hn.Name)
		if name == "" {
			continue
		}
		key := strings.ToLower(name) + "|" + strings.ToLower(hn.Type)
		if _, exists := a.hostnames[key]; !exists {
			a.hostnames[key] = Hostname{Name: name, Type: hn.Type}
		}
	}

	// Status: maximize information (up > down > unknown; concrete reason; newer on parity).
	if shouldReplaceStatus(a.status, a.statusStamp, h.Status, stamp) {
		a.status = h.Status
		a.statusStamp = stamp
	}

	// Host timestamps: earliest non-zero StartTime, latest non-zero EndTime.
	if h.StartTime > 0 && (a.startTime == 0 || h.StartTime < a.startTime) {
		a.startTime = h.StartTime
	}
	if h.EndTime > 0 && h.EndTime > a.endTime {
		a.endTime = h.EndTime
	}
	// TimedOut tracks the newest observation so a newer clean scan clears an older timeout.
	if a.timedOutStamp == (obsStamp{}) || stamp.isNewerThan(a.timedOutStamp) {
		a.timedOut = h.TimedOut
		a.timedOutStamp = stamp
	}
	if h.Comment != "" && (a.comment == "" || stamp.isNewerThan(a.commentStamp)) {
		a.comment = h.Comment
		a.commentStamp = stamp
	}

	// Ports & ExtraPorts.
	if h.Ports != nil {
		for _, p := range h.Ports.Ports {
			proto := strings.ToLower(strings.TrimSpace(p.Protocol))
			if proto == "" {
				proto = "tcp"
			}
			k := portKey{proto: proto, id: p.ID}
			pAcc, exists := a.ports[k]
			if !exists {
				pAcc = &portAccumulator{
					proto:   proto,
					id:      p.ID,
					scripts: make(map[string]scriptState),
				}
				a.ports[k] = pAcc
			}
			pAcc.mergeFrom(p, stamp)
		}

		for _, ep := range h.Ports.ExtraPorts {
			key := ep.State + "|" + extraPortProtoKey(ep)
			existing, ok := a.extraPorts[key]
			if !ok || ep.Count > existing.ep.Count || (ep.Count == existing.ep.Count && stamp.isNewerThan(existing.stamp)) {
				a.extraPorts[key] = extraPortState{ep: ep, stamp: stamp}
			}
		}
	}

	// Host scripts.
	for _, sc := range h.HostScriptList() {
		mergeScriptInto(a.hostScripts, sc, stamp)
	}

	// OS detection.
	if h.OS != nil {
		for _, pu := range h.OS.PortsUsed {
			key := strings.ToLower(pu.Proto) + "|" + strconv.Itoa(pu.PortID) + "|" + pu.State
			a.osPortsUsed[key] = pu
		}
		for _, m := range h.OS.Matches {
			key := m.Name
			existing, ok := a.osMatches[key]
			if !ok {
				a.osMatches[key] = osMatchState{match: cloneOSMatch(m), stamp: stamp}
			} else {
				mergedMatch, mergedStamp := mergeOSMatch(existing.match, existing.stamp, m, stamp)
				a.osMatches[key] = osMatchState{match: mergedMatch, stamp: mergedStamp}
			}
		}
		for _, fp := range h.OS.Fingerprints {
			if fp.Fingerprint != "" {
				a.osFingerprints[fp.Fingerprint] = fp
			}
		}
	}

	// Uptime.
	if h.Uptime != nil && (h.Uptime.Seconds != "" || h.Uptime.LastBoot != "") {
		if a.uptime == nil || uptimeRichness(h.Uptime) > uptimeRichness(a.uptime) ||
			(uptimeRichness(h.Uptime) == uptimeRichness(a.uptime) && stamp.isNewerThan(a.uptimeStamp)) {
			cp := *h.Uptime
			a.uptime = &cp
			a.uptimeStamp = stamp
		}
	}

	// Distance.
	if h.Distance != nil && h.Distance.Value != "" {
		if a.distance == nil || stamp.isNewerThan(a.distStamp) {
			cp := *h.Distance
			a.distance = &cp
			a.distStamp = stamp
		}
	}

	// Sequences.
	if h.TCPSequence != nil && (h.TCPSequence.Index != "" || h.TCPSequence.Values != "") {
		if a.tcpSeq == nil || stamp.isNewerThan(a.tcpSeqStamp) {
			cp := *h.TCPSequence
			a.tcpSeq = &cp
			a.tcpSeqStamp = stamp
		}
	}
	if h.IPIDSequence != nil && (h.IPIDSequence.Class != "" || h.IPIDSequence.Values != "") {
		if a.ipidSeq == nil || stamp.isNewerThan(a.ipidSeqStamp) {
			cp := *h.IPIDSequence
			a.ipidSeq = &cp
			a.ipidSeqStamp = stamp
		}
	}
	if h.TCPTSSequence != nil && (h.TCPTSSequence.Class != "" || h.TCPTSSequence.Values != "") {
		if a.tcptsSeq == nil || stamp.isNewerThan(a.tcptsStamp) {
			cp := *h.TCPTSSequence
			a.tcptsSeq = &cp
			a.tcptsStamp = stamp
		}
	}

	// Trace: prefer more hops; newer on parity.
	if h.Trace != nil && len(h.Trace.Hops) > 0 {
		if a.trace == nil || len(h.Trace.Hops) > len(a.trace.Hops) ||
			(len(h.Trace.Hops) == len(a.trace.Hops) && stamp.isNewerThan(a.traceStamp)) {
			cp := *h.Trace
			cp.Hops = append([]Hop(nil), h.Trace.Hops...)
			a.trace = &cp
			a.traceStamp = stamp
		}
	}

	// Times.
	if h.Times != nil && (h.Times.SRTT != "" || h.Times.RTTVar != "" || h.Times.To != "") {
		if a.times == nil || stamp.isNewerThan(a.timesStamp) {
			cp := *h.Times
			a.times = &cp
			a.timesStamp = stamp
		}
	}

	// Smurfs.
	for _, sm := range h.Smurfs {
		a.smurfs[sm.Responses] = sm
	}
}

func (a *hostAccumulator) build() Host {
	// Addresses: primary IP first, then any extra IPs sorted, then MACs sorted.
	addrs := make([]Address, 0, 1+len(a.extraIPs)+len(a.macs))
	addrs = append(addrs, Address{
		Addr:     a.primaryIP.String(),
		AddrType: a.addrType,
	})
	if len(a.extraIPs) > 0 {
		extraKeys := make([]netip.Addr, 0, len(a.extraIPs))
		for k := range a.extraIPs {
			extraKeys = append(extraKeys, k)
		}
		sort.Slice(extraKeys, func(i, j int) bool {
			return CompareAddr(extraKeys[i], extraKeys[j]) < 0
		})
		for _, k := range extraKeys {
			addrs = append(addrs, a.extraIPs[k])
		}
	}
	if len(a.macs) > 0 {
		macKeys := make([]string, 0, len(a.macs))
		for k := range a.macs {
			macKeys = append(macKeys, k)
		}
		sort.Strings(macKeys)
		for _, k := range macKeys {
			addrs = append(addrs, a.macs[k].addr)
		}
	}

	// Hostnames sorted.
	var hostnames *Hostnames
	if len(a.hostnames) > 0 {
		list := make([]Hostname, 0, len(a.hostnames))
		for _, hn := range a.hostnames {
			list = append(list, hn)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Name != list[j].Name {
				return list[i].Name < list[j].Name
			}
			return list[i].Type < list[j].Type
		})
		hostnames = &Hostnames{Hostnames: list}
	}

	// Ports sorted by (protocol order, protocol name, port ID).
	var ports *Ports
	if len(a.ports) > 0 || len(a.extraPorts) > 0 {
		pList := make([]Port, 0, len(a.ports))
		for _, pa := range a.ports {
			pList = append(pList, pa.build())
		}
		sort.Slice(pList, func(i, j int) bool {
			pi, pj := ProtocolOrder(pList[i].Protocol), ProtocolOrder(pList[j].Protocol)
			if pi != pj {
				return pi < pj
			}
			if pList[i].Protocol != pList[j].Protocol {
				return pList[i].Protocol < pList[j].Protocol
			}
			return pList[i].ID < pList[j].ID
		})

		var epList []ExtraPort
		if len(a.extraPorts) > 0 {
			epList = make([]ExtraPort, 0, len(a.extraPorts))
			for _, eps := range a.extraPorts {
				epList = append(epList, eps.ep)
			}
			sort.Slice(epList, func(i, j int) bool {
				if epList[i].State != epList[j].State {
					return epList[i].State < epList[j].State
				}
				if epList[i].Count != epList[j].Count {
					return epList[i].Count > epList[j].Count
				}
				return extraPortProtoKey(epList[i]) < extraPortProtoKey(epList[j])
			})
		}

		ports = &Ports{
			ExtraPorts: epList,
			Ports:      pList,
		}
	}

	// OS section.
	var osSection *OS
	if len(a.osPortsUsed) > 0 || len(a.osMatches) > 0 || len(a.osFingerprints) > 0 {
		osSection = &OS{}
		for _, pu := range a.osPortsUsed {
			osSection.PortsUsed = append(osSection.PortsUsed, pu)
		}
		sort.Slice(osSection.PortsUsed, func(i, j int) bool {
			if osSection.PortsUsed[i].Proto != osSection.PortsUsed[j].Proto {
				return osSection.PortsUsed[i].Proto < osSection.PortsUsed[j].Proto
			}
			if osSection.PortsUsed[i].PortID != osSection.PortsUsed[j].PortID {
				return osSection.PortsUsed[i].PortID < osSection.PortsUsed[j].PortID
			}
			return osSection.PortsUsed[i].State < osSection.PortsUsed[j].State
		})

		for _, ms := range a.osMatches {
			osSection.Matches = append(osSection.Matches, ms.match)
		}
		sort.Slice(osSection.Matches, func(i, j int) bool {
			ai, aj := osSection.Matches[i].AccuracyInt(), osSection.Matches[j].AccuracyInt()
			if ai != aj {
				return ai > aj // highest accuracy first, matching Nmap
			}
			return osSection.Matches[i].Name < osSection.Matches[j].Name
		})

		for _, fp := range a.osFingerprints {
			osSection.Fingerprints = append(osSection.Fingerprints, fp)
		}
		sort.Slice(osSection.Fingerprints, func(i, j int) bool {
			return osSection.Fingerprints[i].Fingerprint < osSection.Fingerprints[j].Fingerprint
		})
	}

	// Host scripts.
	var hostScript *ScriptGroup
	if len(a.hostScripts) > 0 {
		hostScript = &ScriptGroup{Scripts: sortedScripts(a.hostScripts)}
	}

	// Smurfs.
	var smurfs []Smurf
	if len(a.smurfs) > 0 {
		for _, sm := range a.smurfs {
			smurfs = append(smurfs, sm)
		}
		sort.Slice(smurfs, func(i, j int) bool {
			return smurfs[i].Responses < smurfs[j].Responses
		})
	}

	return Host{
		StartTime:     a.startTime,
		EndTime:       a.endTime,
		TimedOut:      a.timedOut,
		Comment:       a.comment,
		Status:        a.status,
		Addresses:     addrs,
		Hostnames:     hostnames,
		Smurfs:        smurfs,
		Ports:         ports,
		OS:            osSection,
		Uptime:        a.uptime,
		Distance:      a.distance,
		TCPSequence:   a.tcpSeq,
		IPIDSequence:  a.ipidSeq,
		TCPTSSequence: a.tcptsSeq,
		HostScript:    hostScript,
		Trace:         a.trace,
		Times:         a.times,
	}
}

func (p *portAccumulator) mergeFrom(in Port, stamp obsStamp) {
	// 1. State: maximize information; on parity, newer wins.
	if shouldReplacePortState(p.state, p.stateStamp, in.State, stamp) {
		p.state = in.State
		p.stateStamp = stamp
	}

	// 2. Owner.
	if in.Owner != nil && in.Owner.Name != "" {
		if p.owner == nil || stamp.isNewerThan(p.ownerStamp) {
			cp := *in.Owner
			p.owner = &cp
			p.ownerStamp = stamp
		}
	}

	// 3. Service: collect all observations and resolve deterministically at build time.
	if in.Service != nil {
		p.services = append(p.services, timedService{
			service: cloneService(in.Service),
			stamp:   stamp,
		})
	}

	// 4. Scripts: union by ID; richer tier wins; newer wins on parity.
	for _, sc := range in.Scripts {
		mergeScriptInto(p.scripts, sc, stamp)
	}
}

func (p *portAccumulator) build() Port {
	return Port{
		Protocol: p.proto,
		ID:       p.id,
		State:    p.state,
		Owner:    p.owner,
		Service:  resolveServices(p.services),
		Scripts:  sortedScripts(p.scripts),
	}
}

func statusRank(state string) int {
	switch strings.ToLower(state) {
	case "up":
		return 3
	case "down":
		return 2
	case "unknown":
		return 1
	default:
		return 0
	}
}

func reasonInformative(reason string) int {
	r := strings.ToLower(strings.TrimSpace(reason))
	switch r {
	case "", "unknown":
		return 0
	case "no-response", "user-set":
		return 1
	default:
		return 2
	}
}

func shouldReplaceStatus(cur Status, curStamp obsStamp, cand Status, candStamp obsStamp) bool {
	if cur.State == "" {
		return true
	}
	cr, nr := statusRank(cur.State), statusRank(cand.State)
	if nr != cr {
		return nr > cr
	}
	cri, nri := reasonInformative(cur.Reason), reasonInformative(cand.Reason)
	if nri != cri {
		return nri > cri
	}
	return candStamp.isNewerThan(curStamp)
}

func portStateRank(state string) int {
	switch strings.ToLower(state) {
	case "open":
		return 60
	case "open|filtered":
		return 50
	case "closed":
		return 40
	case "closed|filtered":
		return 30
	case "unfiltered":
		return 20
	case "filtered":
		return 10
	default:
		return 0
	}
}

func shouldReplacePortState(cur State, curStamp obsStamp, cand State, candStamp obsStamp) bool {
	if cur.State == "" {
		return true
	}
	cr, nr := portStateRank(cur.State), portStateRank(cand.State)
	if nr != cr {
		return nr > cr
	}
	cri, nri := reasonInformative(cur.Reason), reasonInformative(cand.Reason)
	if nri != cri {
		return nri > cri
	}
	return candStamp.isNewerThan(curStamp)
}

// serviceRichness scores how informative a Service entry is.
func serviceRichness(s *Service) int {
	if s == nil {
		return 0
	}
	score := 0
	if strings.EqualFold(s.Method, "probed") {
		score += 100
	} else if s.Method != "" && !strings.EqualFold(s.Method, "table") {
		score += 50
	}
	score += s.Conf * 3
	if s.Name != "" && s.Name != "unknown" {
		score += 5
	}
	if s.Product != "" {
		score += 25
	}
	if s.Version != "" {
		score += 25
	}
	if s.ExtraInfo != "" {
		score += 15
	}
	if s.OSType != "" {
		score += 10
	}
	if s.DeviceType != "" {
		score += 10
	}
	if s.Hostname != "" {
		score += 10
	}
	if s.Tunnel != "" {
		score += 10
	}
	if s.ServiceFP != "" {
		score += 5
	}
	if len(s.CPEs) > 0 {
		score += 15
	}
	return score
}

func cloneService(s *Service) *Service {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.CPEs) > 0 {
		cp.CPEs = dedupSortedStrings(s.CPEs)
	}
	return &cp
}

// resolveServices combines all Service observations for a port in an order-independent way:
// the richest observation wins (with newer breaking ties on equal richness), and compatible
// empty fields are backfilled without mixing products/versions or attaching stale CPEs.
func resolveServices(obs []timedService) *Service {
	if len(obs) == 0 {
		return nil
	}
	ranked := make([]timedService, len(obs))
	copy(ranked, obs)
	sort.Slice(ranked, func(i, j int) bool {
		si, sj := serviceRichness(ranked[i].service), serviceRichness(ranked[j].service)
		if si != sj {
			return si > sj
		}
		return ranked[i].stamp.isNewerThan(ranked[j].stamp)
	})

	primary := cloneService(ranked[0].service)
	for _, item := range ranked[1:] {
		secondary := item.service
		if secondary == nil {
			continue
		}

		// Product/version compatibility prevents mixing e.g. nginx product with Apache version or stale CPEs.
		sameOrEmptyProduct := primary.Product == "" || secondary.Product == "" || strings.EqualFold(primary.Product, secondary.Product)
		sameOrEmptyVersion := primary.Version == "" || secondary.Version == "" || primary.Version == secondary.Version

		if primary.Name == "" || (primary.Name == "unknown" && secondary.Name != "" && secondary.Name != "unknown") {
			primary.Name = secondary.Name
		}
		if primary.Product == "" && secondary.Product != "" {
			primary.Product = secondary.Product
		}
		if sameOrEmptyProduct {
			if primary.Version == "" && secondary.Version != "" {
				primary.Version = secondary.Version
			}
			if primary.ExtraInfo == "" && secondary.ExtraInfo != "" {
				primary.ExtraInfo = secondary.ExtraInfo
			}
			if primary.LowVer == "" && secondary.LowVer != "" {
				primary.LowVer = secondary.LowVer
			}
			if primary.HighVer == "" && secondary.HighVer != "" {
				primary.HighVer = secondary.HighVer
			}
		}
		if primary.Tunnel == "" {
			primary.Tunnel = secondary.Tunnel
		}
		if primary.Proto == "" {
			primary.Proto = secondary.Proto
		}
		if primary.RPCNum == "" {
			primary.RPCNum = secondary.RPCNum
		}
		if primary.Hostname == "" {
			primary.Hostname = secondary.Hostname
		}
		if primary.OSType == "" {
			primary.OSType = secondary.OSType
		}
		if primary.DeviceType == "" {
			primary.DeviceType = secondary.DeviceType
		}
		if primary.ServiceFP == "" {
			primary.ServiceFP = secondary.ServiceFP
		}
		if primary.Method == "" {
			primary.Method = secondary.Method
		}
		if primary.Conf == 0 {
			primary.Conf = secondary.Conf
		}

		if len(secondary.CPEs) > 0 && sameOrEmptyProduct && sameOrEmptyVersion {
			combined := make([]string, 0, len(primary.CPEs)+len(secondary.CPEs))
			combined = append(combined, primary.CPEs...)
			combined = append(combined, secondary.CPEs...)
			primary.CPEs = dedupSortedStrings(combined)
		}
	}

	return primary
}

// scriptTier classifies a script's information richness into semantic tiers so that
// a shorter but valid newer output replaces an older output (parity -> newer wins),
// while an empty or error-only newer output never overwrites a valid older result.
func scriptTier(s Script) int {
	hasStruct := len(s.Elements) > 0 || len(s.Tables) > 0
	trimmed := strings.TrimSpace(s.Output)
	isErr := strings.HasPrefix(trimmed, "ERROR:") || strings.HasPrefix(trimmed, "TIMEOUT")
	switch {
	case hasStruct && !isErr:
		return 3
	case trimmed != "" && !isErr:
		return 2
	case trimmed != "":
		return 1
	default:
		return 0
	}
}

func mergeScriptInto(dest map[string]scriptState, cand Script, stamp obsStamp) {
	if cand.ID == "" {
		return
	}
	existing, ok := dest[cand.ID]
	if !ok {
		dest[cand.ID] = scriptState{script: cloneScript(cand), stamp: stamp}
		return
	}

	curTier := scriptTier(existing.script)
	candTier := scriptTier(cand)
	if candTier > curTier || (candTier == curTier && stamp.isNewerThan(existing.stamp)) {
		dest[cand.ID] = scriptState{script: cloneScript(cand), stamp: stamp}
	}
}

func cloneScript(s Script) Script {
	cp := Script{
		ID:     s.ID,
		Output: s.Output,
	}
	if len(s.Elements) > 0 {
		cp.Elements = append([]Element(nil), s.Elements...)
	}
	if len(s.Tables) > 0 {
		cp.Tables = make([]Table, len(s.Tables))
		for i := range s.Tables {
			cp.Tables[i] = cloneTable(s.Tables[i])
		}
	}
	return cp
}

func cloneTable(t Table) Table {
	cp := Table{Key: t.Key}
	if len(t.Elements) > 0 {
		cp.Elements = append([]Element(nil), t.Elements...)
	}
	if len(t.Tables) > 0 {
		cp.Tables = make([]Table, len(t.Tables))
		for i := range t.Tables {
			cp.Tables[i] = cloneTable(t.Tables[i])
		}
	}
	return cp
}

func sortedScripts(m map[string]scriptState) []Script {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Script, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k].script)
	}
	return out
}

func cloneOSMatch(m OSMatch) OSMatch {
	cp := m
	if len(m.Classes) > 0 {
		cp.Classes = make([]OSClass, len(m.Classes))
		for i, c := range m.Classes {
			cc := c
			cc.CPEs = dedupSortedStrings(c.CPEs)
			cp.Classes[i] = cc
		}
	}
	return cp
}

func mergeOSMatch(cur OSMatch, curStamp obsStamp, cand OSMatch, candStamp obsStamp) (OSMatch, obsStamp) {
	ca, na := cur.AccuracyInt(), cand.AccuracyInt()
	var primary, secondary OSMatch
	var primaryStamp obsStamp
	if na > ca || (na == ca && candStamp.isNewerThan(curStamp)) {
		primary = cloneOSMatch(cand)
		secondary = cur
		primaryStamp = candStamp
	} else {
		primary = cloneOSMatch(cur)
		secondary = cand
		primaryStamp = curStamp
	}

	classMap := make(map[string]OSClass)
	addClasses := func(list []OSClass) {
		for _, c := range list {
			key := c.Type + "|" + c.Vendor + "|" + c.OSFamily + "|" + c.OSGen
			existing, ok := classMap[key]
			if !ok {
				cc := c
				cc.CPEs = dedupSortedStrings(c.CPEs)
				classMap[key] = cc
			} else {
				if c.AccuracyInt() > existing.AccuracyInt() {
					existing.Accuracy = c.Accuracy
				}
				existing.CPEs = dedupSortedStrings(append(existing.CPEs, c.CPEs...))
				classMap[key] = existing
			}
		}
	}
	addClasses(secondary.Classes)
	addClasses(primary.Classes)

	if len(classMap) > 0 {
		classes := make([]OSClass, 0, len(classMap))
		for _, c := range classMap {
			classes = append(classes, c)
		}
		sort.Slice(classes, func(i, j int) bool {
			if classes[i].AccuracyInt() != classes[j].AccuracyInt() {
				return classes[i].AccuracyInt() > classes[j].AccuracyInt()
			}
			ki := classes[i].Type + "|" + classes[i].Vendor + "|" + classes[i].OSFamily + "|" + classes[i].OSGen
			kj := classes[j].Type + "|" + classes[j].Vendor + "|" + classes[j].OSFamily + "|" + classes[j].OSGen
			return ki < kj
		})
		primary.Classes = classes
	}

	return primary, primaryStamp
}

func uptimeRichness(u *Uptime) int {
	if u == nil {
		return 0
	}
	r := 0
	if u.Seconds != "" {
		r++
	}
	if u.LastBoot != "" {
		r++
	}
	return r
}

func extraPortProtoKey(ep ExtraPort) string {
	protos := make([]string, 0, len(ep.ExtraReasons))
	for _, r := range ep.ExtraReasons {
		if r.Proto != "" {
			protos = append(protos, strings.ToLower(r.Proto))
		}
	}
	return strings.Join(dedupSortedStrings(protos), ",")
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
