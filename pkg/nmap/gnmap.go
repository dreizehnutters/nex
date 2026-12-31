package nmap

import (
	"bufio"
	"os"
	"regexp"
	"strings"
)

func GnmapSplit(path string, name string) error {
	return GnmapSplitToDir(path, "", name)
}

func GnmapSplitToDir(path string, outDir string, name string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	doneRe := regexp.MustCompile(`# Nmap done`)
	hostRe := regexp.MustCompile(`Host: ([0-9a-fA-F:\.]+)`)

	var lines []string
	var header []string
	ip := ""
	flushed := false

	flushHost := func() error {
		if ip == "" {
			return nil
		}
		return writeSplitOutput(outDir, name, ".gnmap", nil, []string{ip}, []byte(strings.Join(lines, "\n")))
	}

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()

		// If we hit this string, there are no more hosts
		if doneRe.MatchString(line) {
			if err := flushHost(); err != nil {
				return err
			}
			flushed = true
			break
		}

		match := hostRe.FindStringSubmatch(line)
		if len(match) == 0 {
			header = append(header, line)
			continue
		}

		if match[1] != ip {
			// Write gnmap file for current host before starting a new host
			if err := flushHost(); err != nil {
				return err
			}
			flushed = false

			ip = match[1]
			lines = append(lines[:0], header...)
		}

		lines = append(lines, line)
	}

	if err := scanner.Err(); err != nil {
		return err
	}
	if !flushed {
		if err := flushHost(); err != nil {
			return err
		}
	}

	return nil
}
