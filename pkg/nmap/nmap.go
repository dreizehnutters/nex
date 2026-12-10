package nmap

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/analog-substance/arsenic/pkg/host"
)

func NmapSplit(path string, name string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	outputName := fmt.Sprintf("%s.nmap", name)

	doneRe := regexp.MustCompile(`# Nmap done`)
	hostRe := regexp.MustCompile(`Nmap scan report for ([^ ]+)(?: \(([0-9a-fA-F:\.]+)\))?$`)

	var currentHost *host.Host
	var lines []string
	commandLine := ""
	flushed := false

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()

		if commandLine == "" {
			commandLine = line
			continue
		}

		// If we hit this string, there are no more hosts
		if doneRe.MatchString(line) {
			if currentHost != nil {
				if err := writeToFile(currentHost, outputName, []byte(strings.Join(lines, "\n"))); err != nil {
					return err
				}
				flushed = true
			}
			break
		}

		if hostRe.MatchString(line) {
			// Write nmap file for current host before starting a new host
			if currentHost != nil {
				if err := writeToFile(currentHost, outputName, []byte(strings.Join(lines, "\n"))); err != nil {
					return err
				}
			}
			flushed = false

			match := hostRe.FindStringSubmatch(line)
			var hostnames []string
			var ip string
			if match[2] == "" {
				ip = match[1]
			} else {
				hostnames = []string{match[1]}
				ip = match[2]
			}

			currentHost, err = getHost(hostnames, []string{ip})
			if err != nil {
				return err
			}

			lines = []string{commandLine}
			continue
		}

		lines = append(lines, line)
	}

	if err := scanner.Err(); err != nil {
		return err
	}
	if !flushed && currentHost != nil {
		if err := writeToFile(currentHost, outputName, []byte(strings.Join(lines, "\n"))); err != nil {
			return err
		}
	}

	return nil
}
