package nmap

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/analog-substance/arsenic/pkg/host"
)

func GnmapSplit(path string, name string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	outputName := fmt.Sprintf("%s.gnmap", name)

	doneRe := regexp.MustCompile(`# Nmap done`)
	hostRe := regexp.MustCompile(`Host: ([0-9a-fA-F:\.]+)`)

	var currentHost *host.Host
	var lines []string
	var header []string
	ip := ""
	flushed := false

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()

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

		match := hostRe.FindStringSubmatch(line)
		if len(match) == 0 {
			header = append(header, line)
			continue
		}

		if match[1] != ip {
			// Write gnmap file for current host before starting a new host
			if currentHost != nil {
				if err := writeToFile(currentHost, outputName, []byte(strings.Join(lines, "\n"))); err != nil {
					return err
				}
			}
			flushed = false

			ip = match[1]

			currentHost, err = getHost([]string{}, []string{ip})
			if err != nil {
				return err
			}

			lines = append(lines[:0], header...)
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
