package nmap

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DiffMode controls which deltas are emitted in the diff Nmap XML.
type DiffMode string

const (
	DiffModeAll     DiffMode = "all"
	DiffModeAdded   DiffMode = "added"
	DiffModeRemoved DiffMode = "removed"
	DiffModeChanged DiffMode = "changed"
)

// ParseDiffMode validates and normalizes a diff mode string.
func ParseDiffMode(s string) (DiffMode, error) {
	switch DiffMode(strings.ToLower(strings.TrimSpace(s))) {
	case "", DiffModeAll:
		return DiffModeAll, nil
	case DiffModeAdded:
		return DiffModeAdded, nil
	case DiffModeRemoved:
		return DiffModeRemoved, nil
	case DiffModeChanged:
		return DiffModeChanged, nil
	default:
		return "", fmt.Errorf("invalid diff mode %q (expected: all, added, removed, changed)", s)
	}
}

// DefaultVolatileScripts are timestamp/clock-based NSE scripts ignored by default
// during diffing unless StrictScripts is enabled.
var DefaultVolatileScripts = map[string]struct{}{
	"clock-skew": {},
	"ssl-date":   {},
	"smb2-time":  {},
}

// DiffOptions configures how baseline and current scans are compared.
type DiffOptions struct {
	Mode            DiffMode
	IgnoreScripts   map[string]struct{}
	NoScriptDiff    bool
	StrictScripts   bool
	PortsOnly       bool
	IncludeClosed   bool
	Protocols       map[string]struct{}
	CommonProtocols bool
	AllProtocols    bool
}

// ScanInfoProtocols returns the set of lowercased protocols declared in r.ScanInfo.
func ScanInfoProtocols(r *Run) map[string]struct{} {
	out := make(map[string]struct{})
	if r == nil {
		return out
	}
	for _, si := range r.ScanInfo {
		if p := strings.ToLower(strings.TrimSpace(si.Protocol)); p != "" {
			out[p] = struct{}{}
		}
	}
	return out
}

// DetectProtocolMismatch compares <scaninfo protocol="..."/> entries between baseline
// and current runs. If both runs declare at least one <scaninfo>, it returns sorted
// protocol names present only in baseline and only in current.
func DetectProtocolMismatch(baseline, current *Run) (onlyInBase, onlyInCurr []string) {
	baseProtos := ScanInfoProtocols(baseline)
	currProtos := ScanInfoProtocols(current)
	if len(baseProtos) == 0 || len(currProtos) == 0 {
		return nil, nil
	}
	for p := range baseProtos {
		if _, ok := currProtos[p]; !ok {
			onlyInBase = append(onlyInBase, p)
		}
	}
	for p := range currProtos {
		if _, ok := baseProtos[p]; !ok {
			onlyInCurr = append(onlyInCurr, p)
		}
	}
	sort.Slice(onlyInBase, func(i, j int) bool {
		pi, pj := ProtocolOrder(onlyInBase[i]), ProtocolOrder(onlyInBase[j])
		if pi != pj {
			return pi < pj
		}
		return onlyInBase[i] < onlyInBase[j]
	})
	sort.Slice(onlyInCurr, func(i, j int) bool {
		pi, pj := ProtocolOrder(onlyInCurr[i]), ProtocolOrder(onlyInCurr[j])
		if pi != pj {
			return pi < pj
		}
		return onlyInCurr[i] < onlyInCurr[j]
	})
	return onlyInBase, onlyInCurr
}

func resolveDiffProtocols(baseline, current *Run, opts DiffOptions) map[string]struct{} {
	var allowed map[string]struct{}
	if len(opts.Protocols) > 0 {
		allowed = make(map[string]struct{}, len(opts.Protocols))
		for p := range opts.Protocols {
			if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
				allowed[t] = struct{}{}
			}
		}
	}
	useCommon := !opts.AllProtocols && (len(allowed) == 0 || opts.CommonProtocols)
	if useCommon {
		baseProtos := ScanInfoProtocols(baseline)
		currProtos := ScanInfoProtocols(current)
		if len(baseProtos) > 0 && len(currProtos) > 0 {
			common := make(map[string]struct{})
			for p := range baseProtos {
				if _, ok := currProtos[p]; ok {
					common[p] = struct{}{}
				}
			}
			if allowed == nil {
				allowed = common
			} else {
				inter := make(map[string]struct{})
				for p := range allowed {
					if _, ok := common[p]; ok {
						inter[p] = struct{}{}
					}
				}
				allowed = inter
			}
		}
	}
	return allowed
}

func protoAllowed(proto string, allowed map[string]struct{}) bool {
	if allowed == nil {
		return true
	}
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "" {
		p = "tcp"
	}
	_, ok := allowed[p]
	return ok
}

// DiffStats summarizes the differences found between baseline and current runs.
type DiffStats struct {
	Mode          DiffMode
	HostsAdded    int
	HostsRemoved  int
	HostsChanged  int
	PortsAdded    int
	PortsRemoved  int
	PortsChanged  int
	ScriptsDiffed int
}

// HasChanges returns true if any host or port delta matched the configured diff mode.
func (s DiffStats) HasChanges() bool {
	return s.HostsAdded+s.HostsRemoved+s.HostsChanged+s.PortsAdded+s.PortsRemoved+s.PortsChanged > 0
}

func (s DiffStats) String() string {
	return fmt.Sprintf(
		"Diff [%s]: hosts (+%d added, -%d improved, ~%d changed) | ports (+%d opened, -%d remediated, ~%d changed)",
		s.Mode,
		s.HostsAdded, s.HostsRemoved, s.HostsChanged,
		s.PortsAdded, s.PortsRemoved, s.PortsChanged,
	)
}

// DiffRuns compares baseline and current Nmap runs and emits a valid, NmapView-compatible
// Nmap XML Run representing the deltas according to opts.Mode.
func DiffRuns(baseline, current *Run, opts DiffOptions) (*Run, DiffStats) {
	mode := opts.Mode
	if mode == "" {
		mode = DiffModeAll
	}
	stats := DiffStats{Mode: mode}

	baseByIP := indexHostsByIP(baseline)
	currByIP := indexHostsByIP(current)

	allIPSet := make(map[netip.Addr]struct{}, len(baseByIP)+len(currByIP))
	for ip := range baseByIP {
		allIPSet[ip] = struct{}{}
	}
	for ip := range currByIP {
		allIPSet[ip] = struct{}{}
	}

	allIPs := make([]netip.Addr, 0, len(allIPSet))
	for ip := range allIPSet {
		allIPs = append(allIPs, ip)
	}
	sort.Slice(allIPs, func(i, j int) bool {
		return CompareAddr(allIPs[i], allIPs[j]) < 0
	})

	allowedProtos := resolveDiffProtocols(baseline, current, opts)
	effOpts := opts
	effOpts.Protocols = allowedProtos
	if effOpts.PortsOnly {
		effOpts.NoScriptDiff = true
	}

	var diffHosts []Host
	for _, ip := range allIPs {
		bHost, inBase := baseByIP[ip]
		cHost, inCurr := currByIP[ip]

		baseUp := inBase && hostIsActive(bHost)
		currUp := inCurr && hostIsActive(cHost)

		switch {
		case !baseUp && currUp:
			// Newly active / added host (regression / new exposure).
			if mode == DiffModeAll || mode == DiffModeAdded {
				h, addedPorts, keep := buildAddedHost(cHost, allowedProtos)
				if !keep {
					continue
				}
				stats.HostsAdded++
				stats.PortsAdded += addedPorts
				diffHosts = append(diffHosts, h)
			}

		case baseUp && !currUp:
			// Previously active host now absent or down (improvement / remediation).
			if mode == DiffModeAll || mode == DiffModeRemoved {
				h, removedPorts, keep := buildRemovedHost(bHost, cHost, mode, allowedProtos)
				if !keep {
					continue
				}
				stats.HostsRemoved++
				stats.PortsRemoved += removedPorts
				diffHosts = append(diffHosts, h)
			}

		case baseUp && currUp:
			// Host present in both: diff ports, services, and scripts.
			h, hAdded, hRemoved, hChanged, sDiffs, ok := buildChangedHost(bHost, cHost, effOpts)
			if ok {
				stats.HostsChanged++
				stats.PortsAdded += hAdded
				stats.PortsRemoved += hRemoved
				stats.PortsChanged += hChanged
				stats.ScriptsDiffed += sDiffs
				diffHosts = append(diffHosts, h)
			}
		}
	}

	out := buildDiffRunMetadata(baseline, current, mode, diffHosts)
	return out, stats
}

// WriteDiffDir runs DiffRuns for all four modes (all, added, removed, changed) in one pass
// against the already-merged baseline and current runs, writing all.xml, added.xml,
// removed.xml, and changed.xml into outDir.
func WriteDiffDir(baseline, current *Run, outDir string, opts DiffOptions) (DiffStats, error) {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return DiffStats{}, fmt.Errorf("creating output directory %q: %w", outDir, err)
	}

	modes := []DiffMode{DiffModeAll, DiffModeAdded, DiffModeRemoved, DiffModeChanged}
	var allStats DiffStats
	for _, m := range modes {
		modeOpts := opts
		modeOpts.Mode = m
		diffRun, stats := DiffRuns(baseline, current, modeOpts)
		if m == DiffModeAll {
			allStats = stats
		}
		target := filepath.Join(outDir, string(m)+".xml")
		if err := diffRun.ToFile(target); err != nil {
			return allStats, fmt.Errorf("writing %s: %w", target, err)
		}
	}
	return allStats, nil
}

func indexHostsByIP(r *Run) map[netip.Addr]*Host {
	m := make(map[netip.Addr]*Host)
	if r == nil {
		return m
	}
	accs := make(map[netip.Addr]*hostAccumulator)
	hasDup := false
	for i := range r.Hosts {
		h := &r.Hosts[i]
		ip, addrType, ok := h.PrimaryIP()
		if !ok {
			continue
		}
		if _, exists := m[ip]; !exists {
			m[ip] = h
		} else {
			hasDup = true
		}
		acc, ok := accs[ip]
		if !ok {
			acc = newHostAccumulator(ip, addrType)
			accs[ip] = acc
		}
		acc.mergeFrom(h, obsStamp{ts: h.EffectiveTimestamp(r.Start), seq: i})
	}
	if hasDup {
		for ip, acc := range accs {
			built := acc.build()
			m[ip] = &built
		}
	}
	return m
}

func sortDiffPorts(ports []Port) {
	sort.Slice(ports, func(i, j int) bool {
		pi, pj := ProtocolOrder(ports[i].Protocol), ProtocolOrder(ports[j].Protocol)
		if pi != pj {
			return pi < pj
		}
		if ports[i].Protocol != ports[j].Protocol {
			return ports[i].Protocol < ports[j].Protocol
		}
		return ports[i].ID < ports[j].ID
	})
}

func hostIsActive(h *Host) bool {
	if h == nil {
		return false
	}
	return strings.EqualFold(h.Status.State, "up") || hasOpenPorts(h)
}

func buildAddedHost(curr *Host, allowedProtos map[string]struct{}) (Host, int, bool) {
	h := cloneHostShell(curr)
	var outPorts []Port
	openCount := 0
	totalOpen := 0

	for _, p := range curr.PortList() {
		if !p.IsOpen() {
			continue
		}
		totalOpen++
		if !protoAllowed(p.Protocol, allowedProtos) {
			continue
		}
		openCount++
		cp := clonePort(p)
		desc := formatServiceShort(p.Service)
		outText := fmt.Sprintf("[ADDED] new host; port opened: %s/%d (%s)", p.Protocol, p.ID, p.State.State)
		if desc != "" {
			outText += " - " + desc
		}
		cp.Scripts = appendDiffScript(cp.Scripts, Script{
			ID:     "nex-diff",
			Output: outText,
			Elements: []Element{
				{Key: "change", Value: "added"},
				{Key: "scope", Value: "new-host"},
				{Key: "before", Value: "absent"},
				{Key: "after", Value: formatPortSummary(p)},
			},
		})
		outPorts = append(outPorts, cp)
	}

	// If a protocol filter is active and the host only had open ports in excluded protocols, skip it.
	if allowedProtos != nil && totalOpen > 0 && openCount == 0 {
		return Host{}, 0, false
	}

	if len(outPorts) > 0 {
		sortDiffPorts(outPorts)
		h.Ports = &Ports{Ports: outPorts}
	}

	summary := fmt.Sprintf("[HOST ADDED] new host discovered (+%d open ports)", openCount)
	h.HostScript = appendHostDiffSummary(curr.HostScript, Script{
		ID:     "nex-diff-summary",
		Output: summary,
		Elements: []Element{
			{Key: "host_change", Value: "added"},
			{Key: "ports_added", Value: fmt.Sprintf("%d", openCount)},
		},
	})

	return h, openCount, true
}

func buildRemovedHost(base, curr *Host, mode DiffMode, allowedProtos map[string]struct{}) (Host, int, bool) {
	h := cloneHostShell(base)
	if mode == DiffModeRemoved {
		// Keep host "up" and remediated ports "open" (reason="remediated") so NmapView's
		// Host Overview / Open Services dashboards render every remediated service cleanly.
		h.Status = Status{State: "up", Reason: "remediated"}
	} else {
		if curr != nil && curr.Status.State != "" {
			h.Status = curr.Status
		} else {
			h.Status = Status{State: "down", Reason: "remediated-in-diff"}
		}
	}

	var outPorts []Port
	removedCount := 0
	totalOpen := 0

	for _, p := range base.PortList() {
		if !p.IsOpen() {
			continue
		}
		totalOpen++
		if !protoAllowed(p.Protocol, allowedProtos) {
			continue
		}
		removedCount++
		cp := clonePort(p)
		if mode == DiffModeRemoved {
			cp.State = State{State: "open", Reason: "remediated"}
		} else {
			cp.State = State{State: "closed", Reason: "remediated-in-diff"}
		}
		desc := formatServiceShort(p.Service)
		outText := fmt.Sprintf("[IMPROVED] host down/removed; port remediated: %s/%d (was %s)", p.Protocol, p.ID, p.State.State)
		if desc != "" {
			outText += " - " + desc
		}
		cp.Scripts = appendDiffScript(cp.Scripts, Script{
			ID:     "nex-diff",
			Output: outText,
			Elements: []Element{
				{Key: "change", Value: "removed"},
				{Key: "scope", Value: "host-removed"},
				{Key: "before", Value: formatPortSummary(p)},
				{Key: "after", Value: "host-down"},
			},
		})
		outPorts = append(outPorts, cp)
	}

	// If a protocol filter is active and the host only had open ports in excluded protocols, skip it.
	if allowedProtos != nil && totalOpen > 0 && removedCount == 0 {
		return Host{}, 0, false
	}

	if len(outPorts) > 0 {
		sortDiffPorts(outPorts)
		h.Ports = &Ports{Ports: outPorts}
	}

	summary := fmt.Sprintf("[HOST IMPROVED] host no longer active (-%d previously open ports)", removedCount)
	h.HostScript = appendHostDiffSummary(base.HostScript, Script{
		ID:     "nex-diff-summary",
		Output: summary,
		Elements: []Element{
			{Key: "host_change", Value: "removed"},
			{Key: "ports_removed", Value: fmt.Sprintf("%d", removedCount)},
		},
	})

	return h, removedCount, true
}

func buildChangedHost(base, curr *Host, opts DiffOptions) (Host, int, int, int, int, bool) {
	mode := opts.Mode
	if mode == "" {
		mode = DiffModeAll
	}

	basePorts := indexPorts(base, opts.Protocols)
	currPorts := indexPorts(curr, opts.Protocols)

	keySet := make(map[portKey]struct{}, len(basePorts)+len(currPorts))
	for k := range basePorts {
		keySet[k] = struct{}{}
	}
	for k := range currPorts {
		keySet[k] = struct{}{}
	}
	keys := make([]portKey, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		pi, pj := ProtocolOrder(keys[i].proto), ProtocolOrder(keys[j].proto)
		if pi != pj {
			return pi < pj
		}
		if keys[i].proto != keys[j].proto {
			return keys[i].proto < keys[j].proto
		}
		return keys[i].id < keys[j].id
	})

	var (
		outPorts      []Port
		addedCount    int
		removedCount  int
		changedCount  int
		scriptsDiffed int
	)

	for _, k := range keys {
		bp, inBase := basePorts[k]
		cp, inCurr := currPorts[k]

		baseOpen := inBase && bp.IsOpen()
		currOpen := inCurr && cp.IsOpen()

		switch {
		case !baseOpen && currOpen:
			// Newly exposed port.
			if mode == DiffModeAll || mode == DiffModeAdded {
				addedCount++
				p := clonePort(cp)
				beforeState := "absent"
				if inBase {
					beforeState = bp.State.State
				}
				desc := formatServiceShort(cp.Service)
				outText := fmt.Sprintf("[ADDED] port opened: %s/%d (%s -> %s)", cp.Protocol, cp.ID, beforeState, cp.State.State)
				if desc != "" {
					outText += " - " + desc
				}
				p.Scripts = appendDiffScript(p.Scripts, Script{
					ID:     "nex-diff",
					Output: outText,
					Elements: []Element{
						{Key: "change", Value: "added"},
						{Key: "before", Value: beforeState},
						{Key: "after", Value: formatPortSummary(cp)},
					},
				})
				outPorts = append(outPorts, p)
			}

		case baseOpen && !currOpen:
			// Remediated port (improvement).
			if mode == DiffModeAll || mode == DiffModeRemoved {
				removedCount++
				p := clonePort(bp)
				afterState := "absent"
				if inCurr {
					afterState = cp.State.State
				}
				if mode == DiffModeRemoved {
					p.State = State{State: "open", Reason: "remediated"}
				} else if inCurr {
					p.State = cp.State
				} else {
					p.State = State{State: "closed", Reason: "remediated-in-diff"}
				}
				desc := formatServiceShort(bp.Service)
				outText := fmt.Sprintf("[IMPROVED] port remediated: %s/%d (%s -> %s)", bp.Protocol, bp.ID, bp.State.State, afterState)
				if desc != "" {
					outText += " - was " + desc
				}
				p.Scripts = appendDiffScript(p.Scripts, Script{
					ID:     "nex-diff",
					Output: outText,
					Elements: []Element{
						{Key: "change", Value: "removed"},
						{Key: "before", Value: formatPortSummary(bp)},
						{Key: "after", Value: afterState},
					},
				})
				outPorts = append(outPorts, p)
			}

		case baseOpen && currOpen:
			// Open in both: check state transition, service/version/CPE, and scripts.
			if mode == DiffModeAll || mode == DiffModeChanged {
				diffs, sChanges := diffOpenPort(bp, cp, opts)
				if len(diffs) > 0 {
					changedCount++
					scriptsDiffed += sChanges
					p := clonePort(cp)
					outText := "[CHANGED] " + strings.Join(diffs, "; ")
					p.Scripts = appendDiffScript(p.Scripts, Script{
						ID:     "nex-diff",
						Output: outText,
						Elements: []Element{
							{Key: "change", Value: "changed"},
							{Key: "before", Value: formatPortSummary(bp)},
							{Key: "after", Value: formatPortSummary(cp)},
						},
					})
					outPorts = append(outPorts, p)
				}
			}

		default:
			// Neither open: optionally track state changes when IncludeClosed is set.
			if opts.IncludeClosed && (mode == DiffModeAll || mode == DiffModeChanged) {
				bState, cState := "absent", "absent"
				if inBase {
					bState = bp.State.State
				}
				if inCurr {
					cState = cp.State.State
				}
				if bState != cState {
					changedCount++
					var p Port
					if inCurr {
						p = clonePort(cp)
					} else {
						p = clonePort(bp)
						state := bp.State.State
						if state == "" {
							state = "closed"
						}
						p.State = State{State: state, Reason: "removed-in-diff"}
					}
					p.Scripts = appendDiffScript(p.Scripts, Script{
						ID:     "nex-diff",
						Output: fmt.Sprintf("[CHANGED] state: %s -> %s", bState, cState),
						Elements: []Element{
							{Key: "change", Value: "changed"},
							{Key: "before", Value: bState},
							{Key: "after", Value: cState},
						},
					})
					outPorts = append(outPorts, p)
				}
			}
		}
	}

	// Host script diffs (included in all / changed modes).
	var hostScriptDiffs []string
	if !opts.NoScriptDiff && !opts.PortsOnly && (mode == DiffModeAll || mode == DiffModeChanged) {
		hostScriptDiffs = diffScripts(base.HostScriptList(), curr.HostScriptList(), opts.IgnoreScripts, opts.StrictScripts)
		scriptsDiffed += len(hostScriptDiffs)
	}

	if len(outPorts) == 0 && len(hostScriptDiffs) == 0 {
		return Host{}, 0, 0, 0, 0, false
	}

	h := cloneHostShell(curr)
	if len(outPorts) > 0 {
		sortDiffPorts(outPorts)
		h.Ports = &Ports{Ports: outPorts}
	}

	parts := []string{}
	if addedCount > 0 {
		parts = append(parts, fmt.Sprintf("+%d opened", addedCount))
	}
	if removedCount > 0 {
		parts = append(parts, fmt.Sprintf("-%d remediated", removedCount))
	}
	if changedCount > 0 {
		parts = append(parts, fmt.Sprintf("~%d changed", changedCount))
	}
	if len(hostScriptDiffs) > 0 {
		parts = append(parts, "host scripts: "+strings.Join(hostScriptDiffs, "; "))
	}

	elems := []Element{
		{Key: "host_change", Value: "changed"},
		{Key: "ports_added", Value: fmt.Sprintf("%d", addedCount)},
		{Key: "ports_removed", Value: fmt.Sprintf("%d", removedCount)},
		{Key: "ports_changed", Value: fmt.Sprintf("%d", changedCount)},
	}
	h.HostScript = appendHostDiffSummary(curr.HostScript, Script{
		ID:       "nex-diff-summary",
		Output:   "[HOST CHANGED] " + strings.Join(parts, ", "),
		Elements: elems,
	})

	return h, addedCount, removedCount, changedCount, scriptsDiffed, true
}

func indexPorts(h *Host, allowedProtos map[string]struct{}) map[portKey]Port {
	m := make(map[portKey]Port)
	if h == nil {
		return m
	}
	for _, p := range h.PortList() {
		proto := strings.ToLower(strings.TrimSpace(p.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		if !protoAllowed(proto, allowedProtos) {
			continue
		}
		m[portKey{proto: proto, id: p.ID}] = p
	}
	return m
}

func diffOpenPort(bp, cp Port, opts DiffOptions) ([]string, int) {
	var diffs []string
	scriptChanges := 0

	if bp.State.State != cp.State.State {
		diffs = append(diffs, fmt.Sprintf("state: %s -> %s", bp.State.State, cp.State.State))
	}

	if opts.PortsOnly {
		return diffs, 0
	}

	bSvc := formatServiceCanonical(bp.Service)
	cSvc := formatServiceCanonical(cp.Service)
	if bSvc != cSvc {
		bDisp := formatServiceShort(bp.Service)
		cDisp := formatServiceShort(cp.Service)
		if bDisp == cDisp {
			bDisp, cDisp = bSvc, cSvc
		}
		diffs = append(diffs, fmt.Sprintf("service: %s -> %s", emptyFallback(bDisp, "none"), emptyFallback(cDisp, "none")))
	}

	if !opts.NoScriptDiff {
		sDiffs := diffScripts(bp.Scripts, cp.Scripts, opts.IgnoreScripts, opts.StrictScripts)
		if len(sDiffs) > 0 {
			scriptChanges = len(sDiffs)
			diffs = append(diffs, "scripts: "+strings.Join(sDiffs, ", "))
		}
	}

	return diffs, scriptChanges
}

func diffScripts(baseScripts, currScripts []Script, ignore map[string]struct{}, strict bool) []string {
	shouldSkip := func(id string) bool {
		if id == "nex-diff" || id == "nex-diff-summary" {
			return true
		}
		if _, skip := ignore[id]; skip {
			return true
		}
		if !strict {
			if _, volatile := DefaultVolatileScripts[id]; volatile {
				return true
			}
		}
		return false
	}

	bMap := make(map[string]Script, len(baseScripts))
	for _, s := range baseScripts {
		if shouldSkip(s.ID) {
			continue
		}
		bMap[s.ID] = s
	}
	cMap := make(map[string]Script, len(currScripts))
	for _, s := range currScripts {
		if shouldSkip(s.ID) {
			continue
		}
		cMap[s.ID] = s
	}

	idSet := make(map[string]struct{}, len(bMap)+len(cMap))
	for id := range bMap {
		idSet[id] = struct{}{}
	}
	for id := range cMap {
		idSet[id] = struct{}{}
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var diffs []string
	for _, id := range ids {
		bs, inB := bMap[id]
		cs, inC := cMap[id]
		switch {
		case !inB && inC:
			if strict {
				diffs = append(diffs, "+"+id)
			}
		case inB && !inC:
			if strict {
				diffs = append(diffs, "-"+id)
			}
		case inB && inC:
			if !scriptsEqual(bs, cs) {
				diffs = append(diffs, "~"+id)
			}
		}
	}
	return diffs
}

func scriptsEqual(a, b Script) bool {
	if strings.TrimSpace(a.Output) != strings.TrimSpace(b.Output) {
		return false
	}
	if !elementsEqual(a.Elements, b.Elements) {
		return false
	}
	return tablesEqual(a.Tables, b.Tables)
}

func elementsEqual(a, b []Element) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Key != b[i].Key || strings.TrimSpace(a[i].Value) != strings.TrimSpace(b[i].Value) {
			return false
		}
	}
	return true
}

func tablesEqual(a, b []Table) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Key != b[i].Key || !elementsEqual(a[i].Elements, b[i].Elements) || !tablesEqual(a[i].Tables, b[i].Tables) {
			return false
		}
	}
	return true
}

func formatServiceShort(s *Service) string {
	if s == nil {
		return ""
	}
	parts := []string{}
	if s.Name != "" {
		if s.Tunnel != "" {
			parts = append(parts, s.Tunnel+"/"+s.Name)
		} else {
			parts = append(parts, s.Name)
		}
	}
	detail := strings.TrimSpace(strings.Join(nonEmpty(s.Product, s.Version, s.ExtraInfo), " "))
	if detail != "" {
		parts = append(parts, detail)
	}
	return strings.Join(parts, ": ")
}

func formatServiceCanonical(s *Service) string {
	if s == nil {
		return ""
	}
	fields := []string{
		strings.TrimSpace(s.Tunnel),
		strings.TrimSpace(s.Name),
		strings.TrimSpace(s.Product),
		strings.TrimSpace(s.Version),
		strings.TrimSpace(s.ExtraInfo),
		strings.TrimSpace(s.OSType),
		strings.TrimSpace(s.DeviceType),
		strings.TrimSpace(s.Hostname),
		strings.TrimSpace(s.Proto),
		strings.TrimSpace(s.RPCNum),
		strings.TrimSpace(s.LowVer),
		strings.TrimSpace(s.HighVer),
		strings.Join(dedupSortedStrings(s.CPEs), ","),
	}
	allEmpty := true
	for _, f := range fields {
		if f != "" {
			allEmpty = false
			break
		}
	}
	if allEmpty {
		return ""
	}
	return strings.Join(fields, "|")
}

func formatPortSummary(p Port) string {
	svc := formatServiceShort(p.Service)
	if svc == "" {
		return p.State.State
	}
	return p.State.State + " (" + svc + ")"
}

func cloneHostShell(h *Host) Host {
	cp := Host{
		StartTime:     h.StartTime,
		EndTime:       h.EndTime,
		TimedOut:      h.TimedOut,
		Comment:       h.Comment,
		Status:        h.Status,
		Addresses:     append([]Address(nil), h.Addresses...),
		Smurfs:        append([]Smurf(nil), h.Smurfs...),
		OS:            h.OS,
		Uptime:        h.Uptime,
		Distance:      h.Distance,
		TCPSequence:   h.TCPSequence,
		IPIDSequence:  h.IPIDSequence,
		TCPTSSequence: h.TCPTSSequence,
		Trace:         h.Trace,
		Times:         h.Times,
	}
	if h.Hostnames != nil {
		cp.Hostnames = &Hostnames{
			Hostnames: append([]Hostname(nil), h.Hostnames.Hostnames...),
		}
	}
	return cp
}

func clonePort(p Port) Port {
	cp := Port{
		Protocol: p.Protocol,
		ID:       p.ID,
		State:    p.State,
		Service:  cloneService(p.Service),
	}
	if p.Owner != nil {
		o := *p.Owner
		cp.Owner = &o
	}
	if len(p.Scripts) > 0 {
		cp.Scripts = make([]Script, len(p.Scripts))
		for i := range p.Scripts {
			cp.Scripts[i] = cloneScript(p.Scripts[i])
		}
	}
	return cp
}

func appendDiffScript(scripts []Script, diffScript Script) []Script {
	out := make([]Script, 0, len(scripts)+1)
	for _, s := range scripts {
		if s.ID == diffScript.ID {
			continue
		}
		out = append(out, s)
	}
	out = append(out, diffScript)
	return out
}

func appendHostDiffSummary(existing *ScriptGroup, summary Script) *ScriptGroup {
	var scripts []Script
	if existing != nil {
		for _, s := range existing.Scripts {
			if s.ID == summary.ID {
				continue
			}
			scripts = append(scripts, cloneScript(s))
		}
	}
	scripts = append([]Script{summary}, scripts...)
	return &ScriptGroup{Scripts: scripts}
}

func buildDiffRunMetadata(baseline, current *Run, mode DiffMode, hosts []Host) *Run {
	scanner := "nmap"
	version := ""
	xmlVer := "1.05"
	var start int64
	startStr := ""
	var finished *Finished
	var scanInfos []ScanInfo
	siSeen := make(map[string]struct{})

	for _, r := range []*Run{baseline, current} {
		if r == nil {
			continue
		}
		if r.Scanner != "" {
			scanner = r.Scanner
		}
		if r.Version != "" {
			version = r.Version
		}
		if r.XMLOutputVersion != "" {
			xmlVer = r.XMLOutputVersion
		}
		if r.Start > 0 && (start == 0 || r.Start > start) {
			start = r.Start
			startStr = r.StartStr
		}
		if r.RunStats != nil && r.RunStats.Finished != nil {
			cp := *r.RunStats.Finished
			finished = &cp
		}
		for _, si := range r.ScanInfo {
			key := strings.ToLower(si.Type) + "|" + strings.ToLower(si.Protocol) + "|" + si.Services
			if _, ok := siSeen[key]; !ok {
				siSeen[key] = struct{}{}
				scanInfos = append(scanInfos, si)
			}
		}
	}

	out := &Run{
		Scanner:          scanner,
		Args:             fmt.Sprintf("nex diff --mode %s", mode),
		Start:            start,
		StartStr:         startStr,
		Version:          version,
		XMLOutputVersion: xmlVer,
		ScanInfo:         scanInfos,
		Hosts:            hosts,
	}
	if finished != nil {
		out.RunStats = &RunStats{Finished: finished}
	}
	out.RecomputeRunStats()
	return out
}

func nonEmpty(vals ...string) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func emptyFallback(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
