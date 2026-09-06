package sshops

import (
	"os"
	"path/filepath"
	"testing"
)

// An Include path is round-tripped through three functions which MUST agree on one encoding.
// Testing the round trip leaves the quoting rule to the implementation while still pinning
// the behaviour on which operators depend.
func TestSSHIncludeDirectiveRoundTripsAwkwardPaths(t *testing.T) {
	paths := map[string]string{
		"space":       "/home/operator/.ssh/ssh config",
		"unicode":     "/home/operator/.ssh/ssh_設定",
		"trailing":    "/home/operator/.ssh/ssh_cluster ",
		"hash":        "/home/operator/.ssh/ssh_#cluster",
		"doublequote": "/home/operator/.ssh/ssh_\"cluster\"",
	}

	for name, includePath := range paths {
		t.Run(name, func(t *testing.T) {
			assertIncludeDirectiveRoundTrips(t, t.TempDir(), includePath)
		})
	}
}

func assertIncludeDirectiveRoundTrips(t *testing.T, home, includePath string) {
	t.Helper()
	if err := AddSSHIncludeDirective(home, includePath); err != nil {
		t.Fatalf("AddSSHIncludeDirective(%q): %v", includePath, err)
	}
	assertIncludeDirectivePresence(t, home, includePath, true, "after adding it")

	if err := RemoveSSHIncludeDirective(home, includePath); err != nil {
		t.Fatalf("RemoveSSHIncludeDirective: %v", err)
	}
	assertIncludeDirectivePresence(t, home, includePath, false, "after removal")
}

func assertIncludeDirectivePresence(t *testing.T, home, includePath string, want bool, when string) {
	t.Helper()
	present, err := HasSSHIncludeDirective(home, includePath)
	if err != nil {
		t.Fatalf("HasSSHIncludeDirective %s: %v", when, err)
	}
	if present != want {
		t.Errorf("HasSSHIncludeDirective(%q) returned %v %s; %v MUST be returned", includePath, present, when, want)
	}
}

// RemoveSSHIncludeDirective MUST reject a newline in includePath, matching
// AddSSHIncludeDirective. A path containing a newline builds a multi-line includeLine which
// never equals a single scanned line, letting an accepted call silently do nothing.
func TestRemoveSSHIncludeDirectiveRejectsNewlineInIncludePath(t *testing.T) {
	home := t.TempDir()
	if err := RemoveSSHIncludeDirective(home, "/tmp/ssh_managed\n  ProxyCommand evil"); err == nil {
		t.Fatalf("RemoveSSHIncludeDirective with a newline in the path returned a nil error; a non-nil error MUST be returned")
	}
}

// A path which is a prefix of another MUST NOT be matched when removing the longer one.
func TestRemoveSSHIncludeDirectiveDoesNotMatchPrefixPaths(t *testing.T) {
	home := t.TempDir()
	shortPath := "/home/operator/.ssh/ssh_cluster"
	longPath := shortPath + "_secondary"

	if err := AddSSHIncludeDirective(home, shortPath); err != nil {
		t.Fatalf("add short path: %v", err)
	}
	if err := AddSSHIncludeDirective(home, longPath); err != nil {
		t.Fatalf("add long path: %v", err)
	}

	if err := RemoveSSHIncludeDirective(home, longPath); err != nil {
		t.Fatalf("RemoveSSHIncludeDirective: %v", err)
	}

	present, err := HasSSHIncludeDirective(home, shortPath)
	if err != nil {
		t.Fatalf("HasSSHIncludeDirective: %v", err)
	}
	if !present {
		t.Errorf("removing %q also removed the prefix path %q", longPath, shortPath)
	}
}

// Removing the last directive MUST leave the file of the operator in place rather than
// deleting a file which the provider did not create.
func TestRemoveSSHIncludeDirectiveKeepsTheFileWhenEmptied(t *testing.T) {
	home := t.TempDir()
	includePath := "/home/operator/.ssh/ssh_cluster"
	if err := AddSSHIncludeDirective(home, includePath); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}

	if err := RemoveSSHIncludeDirective(home, includePath); err != nil {
		t.Fatalf("RemoveSSHIncludeDirective: %v", err)
	}

	if _, err := os.Stat(filepath.Join(home, ".ssh", "config")); err != nil {
		t.Errorf("stat of config after removing the last directive returned %v; the file MUST be retained", err)
	}
}

func TestAddSSHIncludeDirectiveReportsUnwritableConfig(t *testing.T) {
	skipWhenRoot(t)
	home := seedRawConfig(t, practitionerConfig)
	configFile := filepath.Join(home, ".ssh", "config")
	if err := os.Chmod(configFile, 0o400); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(configFile, 0o600) })

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective on a read-only config returned a nil error; a non-nil error MUST be returned")
	}
	if data := readConfig(t, home); data != practitionerConfig {
		t.Errorf("config contains %q; the unwritable file MUST be left untouched", data)
	}
}

func TestHasSSHIncludeDirectiveReportsUnreadableConfig(t *testing.T) {
	skipWhenRoot(t)
	home := seedRawConfig(t, practitionerConfig)
	configFile := filepath.Join(home, ".ssh", "config")
	if err := os.Chmod(configFile, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(configFile, 0o600) })

	if _, err := HasSSHIncludeDirective(home, "/tmp/ssh_managed"); err == nil {
		t.Fatalf("HasSSHIncludeDirective on an unreadable config returned a nil error; a non-nil error MUST be returned")
	}
}

// A missing ~/.ssh directory is the ordinary first-run state and MUST be created rather than
// reported as a failure.
func TestAddSSHIncludeDirectiveCreatesSSHDirectoryWithOwnerOnlyMode(t *testing.T) {
	home := t.TempDir()

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}

	assertMode(t, filepath.Join(home, ".ssh"), 0o700)
}

// Removing a line MUST NOT alter the terminator on the surviving line. A file mixing CRLF and
// bare-LF endings exposes the defect when the removed directive was the last line. The
// surviving "\r\n" truncates to a dangling "\r" which the original file never contained.
func TestRemoveSSHIncludeDirectivePreservesSurvivingLineTerminators(t *testing.T) {
	const includePath = "/tmp/x"
	cases := map[string]struct {
		seed string
		want string
	}{
		"lf_directive_first":                 {"Include /tmp/x\nHost a\n", "Host a\n"},
		"lf_directive_last_trailing_newline": {"Host a\nInclude /tmp/x\n", "Host a\n"},
		"lf_directive_last_no_trailing":      {"Host a\nInclude /tmp/x", "Host a\n"},
		"lf_directive_only_line":             {"Include /tmp/x", ""},
		"crlf_directive_first":               {"Include /tmp/x\r\nHost a\r\n", "Host a\r\n"},
		"crlf_directive_last":                {"Host a\r\nInclude /tmp/x\r\n", "Host a\r\n"},
		"crlf_directive_only_line":           {"Include /tmp/x\r\n", ""},
		"mixed_directive_last_no_trailing":   {"Host a\r\nInclude /tmp/x", "Host a\r\n"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			home := seedRawConfig(t, tc.seed)
			if err := RemoveSSHIncludeDirective(home, includePath); err != nil {
				t.Fatalf("RemoveSSHIncludeDirective: %v", err)
			}
			if got := readConfig(t, home); got != tc.want {
				t.Errorf("seed %q produced result %q; result MUST equal %q", tc.seed, got, tc.want)
			}
		})
	}
}
