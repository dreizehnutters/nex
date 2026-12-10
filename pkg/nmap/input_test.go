package nmap

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveInputFiles_RecursiveDirGlobDedup(t *testing.T) {
	tmp := t.TempDir()
	sub := filepath.Join(tmp, "nested")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}

	f1 := filepath.Join(tmp, "a.xml")
	f2 := filepath.Join(sub, "b.xml")
	ignored := filepath.Join(sub, "notes.txt")
	for _, p := range []string{f1, f2, ignored} {
		if err := os.WriteFile(p, []byte("test"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Pass directory + explicit duplicate file + glob.
	resolved, err := ResolveInputFiles([]string{tmp, f1, filepath.Join(tmp, "*.xml")})
	if err != nil {
		t.Fatalf("ResolveInputFiles: %v", err)
	}
	if len(resolved) != 2 {
		t.Fatalf("expected 2 deduplicated XML files, got %d: %+v", len(resolved), resolved)
	}
	if resolved[0] != f1 || resolved[1] != f2 {
		t.Fatalf("unexpected resolved order: %+v", resolved)
	}
}

func TestResolveInputFiles_GlobWithEmptyDirAndMissingLiteral(t *testing.T) {
	tmp := t.TempDir()
	emptyDir := filepath.Join(tmp, "dir_a_empty")
	fullDir := filepath.Join(tmp, "dir_b_full")
	if err := os.MkdirAll(emptyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fullDir, 0755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(fullDir, "scan.xml")
	if err := os.WriteFile(f, []byte("<nmaprun/>"), 0644); err != nil {
		t.Fatal(err)
	}

	// Glob matching both an empty dir and a populated dir should succeed and return scan.xml.
	resolved, err := ResolveInputFiles([]string{filepath.Join(tmp, "dir_*")})
	if err != nil {
		t.Fatalf("expected glob across empty+populated dirs to succeed, got: %v", err)
	}
	if len(resolved) != 1 || resolved[0] != f {
		t.Fatalf("unexpected resolved files: %+v", resolved)
	}

	// Missing literal path alongside a valid file must return an error instead of silently skipping.
	if _, err := ResolveInputFiles([]string{f, filepath.Join(tmp, "typo-missing.xml")}); err == nil {
		t.Fatalf("expected error for missing literal input file")
	}

	// Stdin sentinel "-" should be preserved and deduplicated.
	stdinResolved, err := ResolveInputFiles([]string{"-", "-", f})
	if err != nil {
		t.Fatalf("ResolveInputFiles with stdin failed: %v", err)
	}
	if len(stdinResolved) != 2 || stdinResolved[0] != "-" || stdinResolved[1] != f {
		t.Fatalf("unexpected stdin resolution: %+v", stdinResolved)
	}
}
