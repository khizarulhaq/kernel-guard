package kernel

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckFile(t *testing.T) {
	dir := t.TempDir()
	readable := writeFixture(t, dir, "readable", "1\n")
	empty := writeFixture(t, dir, "empty", "")

	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"readable", readable, "readable"},
		{"missing", filepath.Join(dir, "missing"), "not found"},
		{"empty", empty, "unreadable (EOF)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := checkFile(tc.path)
			if check.Path != tc.path || check.Status() != tc.want {
				t.Fatalf("checkFile(%q) = %q: %s; want %q: %s", tc.path, check.Path, check.Status(), tc.path, tc.want)
			}
		})
	}
}

func TestFileCheckPermissionDenied(t *testing.T) {
	// Use a wrapped error rather than chmod so this test also works when run as root.
	check := FileCheck{Path: "restricted", err: &fs.PathError{Op: "open", Path: "restricted", Err: fs.ErrPermission}}
	if got := check.Status(); got != "permission denied" {
		t.Fatalf("Status() = %q; want permission denied", got)
	}
}

func TestCheckFirstReadable(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	readable := writeFixture(t, dir, "readable", "1\n")
	skipped := filepath.Join(dir, "skipped")

	checks := checkFirstReadable(missing, readable, skipped)
	if len(checks) != 2 || checks[0].Path != missing || checks[0].Status() != "not found" ||
		checks[1].Path != readable || checks[1].Status() != "readable" {
		t.Fatalf("expected missing then readable, without checking %q; got %+v", skipped, checks)
	}

	checks = checkFirstReadable(missing, skipped)
	if len(checks) != 2 || checks[1].Status() != "not found" {
		t.Fatalf("expected both missing paths to be reported; got %+v", checks)
	}
}

func TestUTSString(t *testing.T) {
	if got := utsString([]int8{'6', '.', '1', 0, 'x'}); got != "6.1" {
		t.Errorf("signed chars: got %q; want 6.1", got)
	}
	if got := utsString([]uint8{'a', 'r', 'm', 0, 'x'}); got != "arm" {
		t.Errorf("unsigned chars: got %q; want arm", got)
	}
}

func writeFixture(t *testing.T, dir, name, contents string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
