package nmap

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

const XMLHeader = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
`

// Run represents a complete Nmap XML document (<nmaprun>).
type Run struct {
	XMLName          xml.Name       `xml:"nmaprun" json:"-"`
	Scanner          string         `xml:"scanner,attr,omitempty" json:"scanner,omitempty"`
	Args             string         `xml:"args,attr,omitempty" json:"args,omitempty"`
	Start            int64          `xml:"start,attr,omitempty" json:"start,omitempty"`
	StartStr         string         `xml:"startstr,attr,omitempty" json:"startstr,omitempty"`
	Version          string         `xml:"version,attr,omitempty" json:"version,omitempty"`
	ProfileName      string         `xml:"profile_name,attr,omitempty" json:"profile_name,omitempty"`
	XMLOutputVersion string         `xml:"xmloutputversion,attr,omitempty" json:"xmloutputversion,omitempty"`
	ScanInfo         []ScanInfo     `xml:"scaninfo,omitempty" json:"scaninfo,omitempty"`
	Verbose          *Verbose       `xml:"verbose,omitempty" json:"verbose,omitempty"`
	Debugging        *Debugging     `xml:"debugging,omitempty" json:"debugging,omitempty"`
	Targets          []Target       `xml:"target,omitempty" json:"targets,omitempty"`
	TaskBegin        []Task         `xml:"taskbegin,omitempty" json:"-"`
	TaskProgress     []TaskProgress `xml:"taskprogress,omitempty" json:"-"`
	TaskEnd          []Task         `xml:"taskend,omitempty" json:"-"`
	HostHints        []HostHint     `xml:"hosthint,omitempty" json:"-"`
	PreScripts       *ScriptGroup   `xml:"prescript,omitempty" json:"prescripts,omitempty"`
	Hosts            []Host         `xml:"host,omitempty" json:"hosts"`
	PostScripts      *ScriptGroup   `xml:"postscript,omitempty" json:"postscripts,omitempty"`
	RunStats         *RunStats      `xml:"runstats,omitempty" json:"runstats,omitempty"`
}

type ScanInfo struct {
	Type        string `xml:"type,attr,omitempty" json:"type,omitempty"`
	ScanFlags   string `xml:"scanflags,attr,omitempty" json:"scanflags,omitempty"`
	Protocol    string `xml:"protocol,attr,omitempty" json:"protocol,omitempty"`
	NumServices int    `xml:"numservices,attr,omitempty" json:"numservices,omitempty"`
	Services    string `xml:"services,attr,omitempty" json:"services,omitempty"`
}

type Verbose struct {
	Level int `xml:"level,attr" json:"level"`
}

type Debugging struct {
	Level int `xml:"level,attr" json:"level"`
}

type Target struct {
	Specification string `xml:"specification,attr,omitempty" json:"specification,omitempty"`
	Status        string `xml:"status,attr,omitempty" json:"status,omitempty"`
	Reason        string `xml:"reason,attr,omitempty" json:"reason,omitempty"`
}

type Task struct {
	Task      string `xml:"task,attr,omitempty"`
	Time      int64  `xml:"time,attr,omitempty"`
	ExtraInfo string `xml:"extrainfo,attr,omitempty"`
}

type TaskProgress struct {
	Task      string `xml:"task,attr,omitempty"`
	Time      int64  `xml:"time,attr,omitempty"`
	Percent   string `xml:"percent,attr,omitempty"`
	Remaining string `xml:"remaining,attr,omitempty"`
	Etc       string `xml:"etc,attr,omitempty"`
}

type HostHint struct {
	Status    Status    `xml:"status"`
	Addresses []Address `xml:"address"`
	Hostnames Hostnames `xml:"hostnames"`
}

type ScriptGroup struct {
	Scripts []Script `xml:"script,omitempty" json:"scripts,omitempty"`
}

type Host struct {
	StartTime     int64          `xml:"starttime,attr,omitempty" json:"starttime,omitempty"`
	EndTime       int64          `xml:"endtime,attr,omitempty" json:"endtime,omitempty"`
	TimedOut      string         `xml:"timedout,attr,omitempty" json:"timedout,omitempty"`
	Comment       string         `xml:"comment,attr,omitempty" json:"comment,omitempty"`
	Status        Status         `xml:"status" json:"status"`
	Addresses     []Address      `xml:"address" json:"addresses"`
	Hostnames     *Hostnames     `xml:"hostnames,omitempty" json:"hostnames,omitempty"`
	Smurfs        []Smurf        `xml:"smurf,omitempty" json:"smurfs,omitempty"`
	Ports         *Ports         `xml:"ports,omitempty" json:"ports,omitempty"`
	OS            *OS            `xml:"os,omitempty" json:"os,omitempty"`
	Uptime        *Uptime        `xml:"uptime,omitempty" json:"uptime,omitempty"`
	Distance      *Distance      `xml:"distance,omitempty" json:"distance,omitempty"`
	TCPSequence   *TCPSequence   `xml:"tcpsequence,omitempty" json:"tcpsequence,omitempty"`
	IPIDSequence  *IPIDSequence  `xml:"ipidsequence,omitempty" json:"ipidsequence,omitempty"`
	TCPTSSequence *TCPTSSequence `xml:"tcptssequence,omitempty" json:"tcptssequence,omitempty"`
	HostScript    *ScriptGroup   `xml:"hostscript,omitempty" json:"hostscript,omitempty"`
	Trace         *Trace         `xml:"trace,omitempty" json:"trace,omitempty"`
	Times         *Times         `xml:"times,omitempty" json:"times,omitempty"`
}

type Status struct {
	State     string `xml:"state,attr,omitempty" json:"state,omitempty"`
	Reason    string `xml:"reason,attr,omitempty" json:"reason,omitempty"`
	ReasonTTL string `xml:"reason_ttl,attr,omitempty" json:"reason_ttl,omitempty"`
}

type Address struct {
	Addr     string `xml:"addr,attr" json:"addr"`
	AddrType string `xml:"addrtype,attr,omitempty" json:"addrtype,omitempty"`
	Vendor   string `xml:"vendor,attr,omitempty" json:"vendor,omitempty"`
}

func (a Address) String() string {
	return a.Addr
}

func (a Address) IsIP() bool {
	if strings.EqualFold(a.AddrType, "ipv4") || strings.EqualFold(a.AddrType, "ipv6") {
		return true
	}
	if a.AddrType != "" {
		return false
	}
	_, err := netip.ParseAddr(a.Addr)
	return err == nil
}

func (a Address) IsMAC() bool {
	return strings.EqualFold(a.AddrType, "mac")
}

type Hostnames struct {
	Hostnames []Hostname `xml:"hostname,omitempty" json:"hostnames,omitempty"`
}

type Hostname struct {
	Name string `xml:"name,attr" json:"name"`
	Type string `xml:"type,attr,omitempty" json:"type,omitempty"`
}

type Smurf struct {
	Responses string `xml:"responses,attr" json:"responses"`
}

type Ports struct {
	ExtraPorts []ExtraPort `xml:"extraports,omitempty" json:"extraports,omitempty"`
	Ports      []Port      `xml:"port,omitempty" json:"ports,omitempty"`
}

type ExtraPort struct {
	State        string        `xml:"state,attr" json:"state"`
	Count        int           `xml:"count,attr" json:"count"`
	ExtraReasons []ExtraReason `xml:"extrareasons,omitempty" json:"extrareasons,omitempty"`
}

type ExtraReason struct {
	Reason string `xml:"reason,attr" json:"reason"`
	Count  int    `xml:"count,attr" json:"count"`
	Proto  string `xml:"proto,attr,omitempty" json:"proto,omitempty"`
	Ports  string `xml:"ports,attr,omitempty" json:"ports,omitempty"`
}

type Port struct {
	Protocol string   `xml:"protocol,attr" json:"protocol"`
	ID       uint16   `xml:"portid,attr" json:"id"`
	State    State    `xml:"state" json:"state"`
	Owner    *Owner   `xml:"owner,omitempty" json:"owner,omitempty"`
	Service  *Service `xml:"service,omitempty" json:"service,omitempty"`
	Scripts  []Script `xml:"script,omitempty" json:"scripts,omitempty"`
}

type State struct {
	State     string `xml:"state,attr" json:"state"`
	Reason    string `xml:"reason,attr,omitempty" json:"reason,omitempty"`
	ReasonTTL string `xml:"reason_ttl,attr,omitempty" json:"reason_ttl,omitempty"`
	ReasonIP  string `xml:"reason_ip,attr,omitempty" json:"reason_ip,omitempty"`
}

type Owner struct {
	Name string `xml:"name,attr" json:"name"`
}

type Service struct {
	Name       string   `xml:"name,attr,omitempty" json:"name,omitempty"`
	Conf       int      `xml:"conf,attr,omitempty" json:"conf,omitempty"`
	Method     string   `xml:"method,attr,omitempty" json:"method,omitempty"`
	Version    string   `xml:"version,attr,omitempty" json:"version,omitempty"`
	Product    string   `xml:"product,attr,omitempty" json:"product,omitempty"`
	ExtraInfo  string   `xml:"extrainfo,attr,omitempty" json:"extrainfo,omitempty"`
	Tunnel     string   `xml:"tunnel,attr,omitempty" json:"tunnel,omitempty"`
	Proto      string   `xml:"proto,attr,omitempty" json:"proto,omitempty"`
	RPCNum     string   `xml:"rpcnum,attr,omitempty" json:"rpcnum,omitempty"`
	LowVer     string   `xml:"lowver,attr,omitempty" json:"lowver,omitempty"`
	HighVer    string   `xml:"highver,attr,omitempty" json:"highver,omitempty"`
	Hostname   string   `xml:"hostname,attr,omitempty" json:"hostname,omitempty"`
	OSType     string   `xml:"ostype,attr,omitempty" json:"ostype,omitempty"`
	DeviceType string   `xml:"devicetype,attr,omitempty" json:"devicetype,omitempty"`
	ServiceFP  string   `xml:"servicefp,attr,omitempty" json:"servicefp,omitempty"`
	CPEs       []string `xml:"cpe,omitempty" json:"cpes,omitempty"`
}

type Script struct {
	ID       string    `xml:"id,attr" json:"id"`
	Output   string    `xml:"output,attr" json:"output"`
	Elements []Element `xml:"elem,omitempty" json:"elements,omitempty"`
	Tables   []Table   `xml:"table,omitempty" json:"tables,omitempty"`
}

type Table struct {
	Key      string    `xml:"key,attr,omitempty" json:"key,omitempty"`
	Tables   []Table   `xml:"table,omitempty" json:"tables,omitempty"`
	Elements []Element `xml:"elem,omitempty" json:"elements,omitempty"`
}

type Element struct {
	Key   string `xml:"key,attr,omitempty" json:"key,omitempty"`
	Value string `xml:",chardata" json:"value"`
}

type OS struct {
	PortsUsed    []PortUsed      `xml:"portused,omitempty" json:"portsused,omitempty"`
	Matches      []OSMatch       `xml:"osmatch,omitempty" json:"matches,omitempty"`
	Fingerprints []OSFingerprint `xml:"osfingerprint,omitempty" json:"fingerprints,omitempty"`
}

type PortUsed struct {
	State  string `xml:"state,attr" json:"state"`
	Proto  string `xml:"proto,attr" json:"proto"`
	PortID int    `xml:"portid,attr" json:"portid"`
}

type OSMatch struct {
	Name     string    `xml:"name,attr" json:"name"`
	Accuracy string    `xml:"accuracy,attr,omitempty" json:"accuracy,omitempty"`
	Line     string    `xml:"line,attr,omitempty" json:"line,omitempty"`
	Classes  []OSClass `xml:"osclass,omitempty" json:"classes,omitempty"`
}

func (m OSMatch) AccuracyInt() int {
	v, _ := strconv.Atoi(m.Accuracy)
	return v
}

type OSClass struct {
	Type     string   `xml:"type,attr,omitempty" json:"type,omitempty"`
	Vendor   string   `xml:"vendor,attr,omitempty" json:"vendor,omitempty"`
	OSFamily string   `xml:"osfamily,attr,omitempty" json:"osfamily,omitempty"`
	OSGen    string   `xml:"osgen,attr,omitempty" json:"osgen,omitempty"`
	Accuracy string   `xml:"accuracy,attr,omitempty" json:"accuracy,omitempty"`
	CPEs     []string `xml:"cpe,omitempty" json:"cpes,omitempty"`
}

func (c OSClass) AccuracyInt() int {
	v, _ := strconv.Atoi(c.Accuracy)
	return v
}

type OSFingerprint struct {
	Fingerprint string `xml:"fingerprint,attr" json:"fingerprint"`
}

type Uptime struct {
	Seconds  string `xml:"seconds,attr,omitempty" json:"seconds,omitempty"`
	LastBoot string `xml:"lastboot,attr,omitempty" json:"lastboot,omitempty"`
}

type Distance struct {
	Value string `xml:"value,attr" json:"value"`
}

type TCPSequence struct {
	Index      string `xml:"index,attr,omitempty" json:"index,omitempty"`
	Difficulty string `xml:"difficulty,attr,omitempty" json:"difficulty,omitempty"`
	Values     string `xml:"values,attr,omitempty" json:"values,omitempty"`
}

type IPIDSequence struct {
	Class  string `xml:"class,attr,omitempty" json:"class,omitempty"`
	Values string `xml:"values,attr,omitempty" json:"values,omitempty"`
}

type TCPTSSequence struct {
	Class  string `xml:"class,attr,omitempty" json:"class,omitempty"`
	Values string `xml:"values,attr,omitempty" json:"values,omitempty"`
}

type Trace struct {
	Port  string `xml:"port,attr,omitempty" json:"port,omitempty"`
	Proto string `xml:"proto,attr,omitempty" json:"proto,omitempty"`
	Hops  []Hop  `xml:"hop,omitempty" json:"hops,omitempty"`
}

type Hop struct {
	TTL    string `xml:"ttl,attr,omitempty" json:"ttl,omitempty"`
	RTT    string `xml:"rtt,attr,omitempty" json:"rtt,omitempty"`
	IPAddr string `xml:"ipaddr,attr,omitempty" json:"ipaddr,omitempty"`
	Host   string `xml:"host,attr,omitempty" json:"host,omitempty"`
}

type Times struct {
	SRTT   string `xml:"srtt,attr,omitempty" json:"srtt,omitempty"`
	RTTVar string `xml:"rttvar,attr,omitempty" json:"rttvar,omitempty"`
	To     string `xml:"to,attr,omitempty" json:"to,omitempty"`
}

type RunStats struct {
	Finished *Finished  `xml:"finished,omitempty" json:"finished,omitempty"`
	Hosts    *HostStats `xml:"hosts,omitempty" json:"hosts,omitempty"`
}

type Finished struct {
	Time     int64  `xml:"time,attr,omitempty" json:"time,omitempty"`
	TimeStr  string `xml:"timestr,attr,omitempty" json:"timestr,omitempty"`
	Summary  string `xml:"summary,attr,omitempty" json:"summary,omitempty"`
	Elapsed  string `xml:"elapsed,attr,omitempty" json:"elapsed,omitempty"`
	Exit     string `xml:"exit,attr,omitempty" json:"exit,omitempty"`
	ErrorMsg string `xml:"errormsg,attr,omitempty" json:"errormsg,omitempty"`
}

type HostStats struct {
	Up    int `xml:"up,attr" json:"up"`
	Down  int `xml:"down,attr" json:"down"`
	Total int `xml:"total,attr" json:"total"`
}

// ParseRun parses Nmap XML bytes into a lossless Run, supporting UTF-8 as well as
// legacy Nmap encodings such as ISO-8859-1 / Latin-1, US-ASCII, and Windows-1252.
func ParseRun(data []byte) (*Run, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.CharsetReader = nmapCharsetReader
	var run Run
	if err := dec.Decode(&run); err != nil {
		return nil, err
	}
	if run.XMLName.Local != "nmaprun" {
		return nil, fmt.Errorf("unexpected root XML element %q (expected nmaprun)", run.XMLName.Local)
	}
	return &run, nil
}

var cp1252Map = [32]rune{
	0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
	0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
}

type singleByteUTF8Reader struct {
	r       io.Reader
	cp1252  bool
	inBuf   [1024]byte
	pending []byte
}

func (s *singleByteUTF8Reader) Read(p []byte) (int, error) {
	if len(s.pending) > 0 {
		n := copy(p, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	n, err := s.r.Read(s.inBuf[:])
	if n == 0 {
		return 0, err
	}
	out := make([]byte, 0, n*2)
	for _, b := range s.inBuf[:n] {
		r := rune(b)
		if s.cp1252 && b >= 0x80 && b <= 0x9F {
			r = cp1252Map[b-0x80]
		}
		out = utf8.AppendRune(out, r)
	}
	copied := copy(p, out)
	if copied < len(out) {
		s.pending = out[copied:]
		return copied, nil
	}
	return copied, err
}

func nmapCharsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "utf-8", "utf8", "us-ascii", "ascii":
		return input, nil
	case "iso-8859-1", "iso8859-1", "iso_8859-1", "latin1", "latin-1":
		return &singleByteUTF8Reader{r: input}, nil
	case "windows-1252", "cp1252":
		return &singleByteUTF8Reader{r: input, cp1252: true}, nil
	default:
		return nil, fmt.Errorf("unsupported XML charset %q", charset)
	}
}

// ParseRunReader reads all Nmap XML bytes from r and parses them into a lossless Run.
func ParseRunReader(r io.Reader) (*Run, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return ParseRun(data)
}

// ParseRunFile reads and parses an Nmap XML file (or os.Stdin when path == "-").
func ParseRunFile(path string) (*Run, error) {
	if path == "-" {
		return ParseRunReader(os.Stdin)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseRun(data)
}

// MarshalXMLBytes serializes a Run into clean, NmapView-compatible Nmap XML.
func (r *Run) MarshalXMLBytes() ([]byte, error) {
	out, err := xml.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	res := make([]byte, 0, len(XMLHeader)+len(out)+1)
	res = append(res, []byte(XMLHeader)...)
	res = append(res, out...)
	res = append(res, '\n')
	return res, nil
}

// ToFile writes the Run as Nmap XML to path (or stdout when path == "-").
func (r *Run) ToFile(path string) error {
	data, err := r.MarshalXMLBytes()
	if err != nil {
		return err
	}
	if path == "-" {
		_, err = os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// PrimaryIP returns the host's canonical primary IP address (IPv4 or IPv6) and its addrtype.
// MAC addresses are skipped.
func (h *Host) PrimaryIP() (addr netip.Addr, addrType string, ok bool) {
	for _, a := range h.Addresses {
		if a.IsMAC() {
			continue
		}
		if parsed, err := netip.ParseAddr(strings.TrimSpace(a.Addr)); err == nil {
			parsed = parsed.Unmap()
			if parsed.Is4() {
				return parsed, "ipv4", true
			}
			return parsed, "ipv6", true
		}
	}
	return netip.Addr{}, "", false
}

// IPAddresses returns all canonical IP addresses (excluding MAC) on the host.
func (h *Host) IPAddresses() []netip.Addr {
	var ips []netip.Addr
	seen := make(map[netip.Addr]struct{})
	for _, a := range h.Addresses {
		if a.IsMAC() {
			continue
		}
		if parsed, err := netip.ParseAddr(strings.TrimSpace(a.Addr)); err == nil {
			parsed = parsed.Unmap()
			if _, exists := seen[parsed]; !exists {
				seen[parsed] = struct{}{}
				ips = append(ips, parsed)
			}
		}
	}
	return ips
}

// HostnameList returns the slice of Hostname entries on the host (nil-safe).
func (h *Host) HostnameList() []Hostname {
	if h.Hostnames == nil {
		return nil
	}
	return h.Hostnames.Hostnames
}

// PortList returns the slice of Port entries on the host (nil-safe).
func (h *Host) PortList() []Port {
	if h.Ports == nil {
		return nil
	}
	return h.Ports.Ports
}

// HostScriptList returns the slice of host-level scripts (nil-safe).
func (h *Host) HostScriptList() []Script {
	if h.HostScript == nil {
		return nil
	}
	return h.HostScript.Scripts
}

// IsOpen returns true if the port state is "open" or "open|filtered".
func (p *Port) IsOpen() bool {
	return p.State.State == "open" || p.State.State == "open|filtered"
}

// IsStrictlyOpen returns true if the port state is exactly "open".
func (p *Port) IsStrictlyOpen() bool {
	return p.State.State == "open"
}

// ServiceName returns the port's service name or empty string if absent.
func (p *Port) ServiceName() string {
	if p.Service == nil {
		return ""
	}
	return p.Service.Name
}

// EffectiveTimestamp returns the best timestamp for a host, falling back to runStart.
func (h *Host) EffectiveTimestamp(runStart int64) int64 {
	if h.EndTime > 0 {
		return h.EndTime
	}
	if h.StartTime > 0 {
		return h.StartTime
	}
	return runStart
}

// RecomputeRunStats recalculates <runstats><hosts up="..." down="..." total="..."/> from r.Hosts
// and ensures <finished> is present with a consistent summary for Nmap DTD compliance.
func (r *Run) RecomputeRunStats() {
	var up, down int
	for i := range r.Hosts {
		if strings.EqualFold(r.Hosts[i].Status.State, "up") {
			up++
		} else {
			down++
		}
	}
	if r.RunStats == nil {
		r.RunStats = &RunStats{}
	}
	if r.RunStats.Finished == nil {
		r.RunStats.Finished = &Finished{
			Time:    r.Start,
			TimeStr: r.StartStr,
			Exit:    "success",
		}
	} else {
		fin := *r.RunStats.Finished
		fin.Exit = "success"
		fin.ErrorMsg = ""
		r.RunStats.Finished = &fin
	}
	r.RunStats.Finished.Summary = fmt.Sprintf("Nmap done: %d IP addresses (%d hosts up)", len(r.Hosts), up)
	r.RunStats.Hosts = &HostStats{
		Up:    up,
		Down:  down,
		Total: len(r.Hosts),
	}
}

// ProtocolOrder provides deterministic sort priority for port protocols.
func ProtocolOrder(proto string) int {
	switch strings.ToLower(proto) {
	case "tcp":
		return 0
	case "udp":
		return 1
	case "sctp":
		return 2
	case "ip":
		return 3
	default:
		return 4
	}
}

// CompareAddr compares two netip.Addrs so IPv4 comes before IPv6 and each is sorted numerically.
func CompareAddr(a, b netip.Addr) int {
	if a.Is4() != b.Is4() {
		if a.Is4() {
			return -1
		}
		return 1
	}
	return a.Compare(b)
}
