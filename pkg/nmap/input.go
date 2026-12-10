package nmap

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func walkDirXMLs(dir string) ([]string, error) {
	var dirFiles []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.EqualFold(filepath.Ext(d.Name()), ".xml") {
			dirFiles = append(dirFiles, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking directory %q: %w", dir, err)
	}
	sort.Strings(dirFiles)
	return dirFiles, nil
}

func hasGlobMeta(s string) bool {
	return strings.ContainsAny(s, "*?[\\")
}

// ResolveInputFiles resolves a list of files, glob patterns, and directories
// (recursively discovering *.xml files in directories) into a deduplicated,
// deterministically ordered list of file paths.
func ResolveInputFiles(inputs []string) ([]string, error) {
	seen := make(map[string]struct{})
	var resolved []string

	addFile := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = filepath.Clean(p)
		}
		if _, exists := seen[abs]; exists {
			return
		}
		seen[abs] = struct{}{}
		resolved = append(resolved, p)
	}

	for _, raw := range inputs {
		pattern := strings.TrimSpace(raw)
		if pattern == "" {
			continue
		}

		// Preserve "-" as stdin sentinel (deduplicated).
		if pattern == "-" {
			if _, exists := seen["-"]; !exists {
				seen["-"] = struct{}{}
				resolved = append(resolved, "-")
			}
			continue
		}

		// Direct path check first (handles literal paths and directories).
		info, statErr := os.Stat(pattern)
		if statErr == nil {
			if info.IsDir() {
				dirFiles, err := walkDirXMLs(pattern)
				if err != nil {
					return nil, err
				}
				for _, f := range dirFiles {
					addFile(f)
				}
				continue
			}
			addFile(pattern)
			continue
		}

		// If there are no glob metacharacters, surface missing literal paths instead of silently skipping.
		if !hasGlobMeta(pattern) {
			return nil, fmt.Errorf("input path %q: %w", pattern, statErr)
		}

		// Otherwise expand glob pattern.
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid glob %q: %w", pattern, err)
		}
		sort.Strings(matches)
		for _, m := range matches {
			mInfo, mStatErr := os.Stat(m)
			if mStatErr != nil {
				continue
			}
			if mInfo.IsDir() {
				dirFiles, walkErr := walkDirXMLs(m)
				if walkErr != nil {
					return nil, walkErr
				}
				for _, sf := range dirFiles {
					addFile(sf)
				}
				continue
			}
			addFile(m)
		}
	}

	if len(resolved) == 0 {
		return nil, fmt.Errorf("no input XML files found")
	}

	return resolved, nil
}
