package nmap

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/analog-substance/arsenic/pkg/host"
)

func getHost(hostnames []string, ips []string) (*host.Host, error) {
	var err error

	currentHost := host.GetFirst(append(hostnames, ips...)...)
	if currentHost == nil {
		currentHost, err = host.AddHost(hostnames, ips)
		if err != nil {
			return nil, err
		}
	}
	return currentHost, nil
}

func writeToFile(h *host.Host, name string, data []byte) error {
	path := filepath.Join(h.Dir, "recon", name)
	err := os.WriteFile(path, data, 0644)
	if err != nil {
		return err
	}
	return nil
}

func sanitizeSplitFilename(label string) string {
	s := strings.TrimSpace(label)
	if s == "" {
		return "unknown"
	}
	replacer := strings.NewReplacer(
		":", "-",
		"/", "_",
		"\\", "_",
		" ", "_",
	)
	return replacer.Replace(s)
}

func writeSplitOutput(outDir, name, ext string, hostnames, ips []string, data []byte) error {
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0755); err != nil {
			return fmt.Errorf("creating output directory %q: %w", outDir, err)
		}
		label := ""
		for _, ip := range ips {
			if t := strings.TrimSpace(ip); t != "" {
				label = t
				break
			}
		}
		if label == "" {
			for _, hn := range hostnames {
				if t := strings.TrimSpace(hn); t != "" {
					label = t
					break
				}
			}
		}
		base := sanitizeSplitFilename(label)
		filename := base + ext
		if strings.TrimSpace(name) != "" {
			filename = fmt.Sprintf("%s-%s%s", base, strings.TrimSpace(name), ext)
		}
		return os.WriteFile(filepath.Join(outDir, filename), data, 0644)
	}

	currentHost, err := getHost(hostnames, ips)
	if err != nil {
		return err
	}
	if strings.TrimSpace(name) == "" {
		name = "nmap-tcp"
	}
	return writeToFile(currentHost, fmt.Sprintf("%s%s", name, ext), data)
}

func hasOpenPorts(h *Host) bool {
	if h == nil {
		return false
	}
	for _, p := range h.PortList() {
		if portIsOpen(&p) {
			return true
		}
	}
	return false
}

func portIsOpen(port *Port) bool {
	return port.IsOpen()
}
