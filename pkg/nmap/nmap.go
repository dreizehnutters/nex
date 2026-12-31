package nmap

import (
	"bufio"
	"os"
	"regexp"
	"strings"
)

func NmapSplit(path string, name string) error {
	return NmapSplitToDir(path, "", name)
}

func NmapSplitToDir(path string, outDir string, name string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	doneRe := regexp.MustCompile(`# Nmap done`)
	hostRe := regexp.MustCompile(`Nmap scan report for ([^ ]+)(?: \(([0-9a-fA-F:\.]+)\))?$`)

	var curHostnames []string
	var curIP string
	hasHost := false
	var lines []string
	commandLine := ""
	flushed := false

	flushHost := func() error {
		if !hasHost {
			return nil
		}
		return writeSplitOutput(outDir, name, ".nmap", curHostnames, []string{curIP}, []byte(strings.Join(lines, "\n")))
	}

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
			if err := flushHost(); err != nil {
				return err
			}
			flushed = true
			break
		}

		if hostRe.MatchString(line) {
			// Write nmap file for current host before starting a new host
			if err := flushHost(); err != nil {
				return err
			}
			flushed = false

			match := hostRe.FindStringSubmatch(line)
			curHostnames = nil
			curIP = ""
			if match[2] == "" {
				curIP = match[1]
			} else {
				curHostnames = []string{match[1]}
				curIP = match[2]
			}
			hasHost = true

			lines = []string{commandLine}
			continue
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
