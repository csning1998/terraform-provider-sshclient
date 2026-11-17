package include

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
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
// never equals a single scanned line. An accepted call would therefore silently do nothing.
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
// deleting a file which the package did not create.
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
	testutil.SkipWhenRoot(t)
	home := seedRawConfig(t, testutil.PractitionerConfig)
	configFile := filepath.Join(home, ".ssh", "config")
	if err := os.Chmod(configFile, 0o400); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(configFile, 0o600) })

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective on a read-only config returned a nil error; a non-nil error MUST be returned")
	}
	if data := readConfig(t, home); data != testutil.PractitionerConfig {
		t.Errorf("config contains %q; the unwritable file MUST be left untouched", data)
	}
}

func TestHasSSHIncludeDirectiveReportsUnreadableConfig(t *testing.T) {
	testutil.SkipWhenRoot(t)
	home := seedRawConfig(t, testutil.PractitionerConfig)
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

	testutil.AssertMode(t, filepath.Join(home, ".ssh"), 0o700)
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

// An operator whose ~/.ssh/config is a symlink into a dotfiles repository MUST keep the
// symlink. An atomic replace which renames over the link silently detaches the file.
func TestAddSSHIncludeDirectivePreservesSymlinkedConfig(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(home, "dotfiles_ssh_config")
	if err := os.WriteFile(target, []byte(testutil.PractitionerConfig), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	configFile := filepath.Join(sshDir, "config")
	if err := os.Symlink(target, configFile); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}

	info, err := os.Lstat(configFile)
	if err != nil {
		t.Fatalf("lstat config: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("~/.ssh/config is no longer a symlink; the link of the operator MUST be retained")
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read symlink target: %v", err)
	}
	if !strings.Contains(string(data), "Include /tmp/ssh_managed") {
		t.Errorf("symlink target contains %q; the Include directive MUST be written through the link", string(data))
	}
}

// OpenSSH terminates a directive at CRLF. A config saved by a Windows editor therefore contains
// "Include <path>\r". Exact string comparison never matches that trailing \r. The mismatch
// produces a duplicate on add and a permanent leak on remove.
func TestSSHIncludeDirectiveHandlesCRLFTerminatedLines(t *testing.T) {
	includePath := "/tmp/ssh_managed"
	seed := "Include " + includePath + "\r\nHost manual\r\n  HostName 10.0.0.9\r\n"

	t.Run("has", func(t *testing.T) {
		home := seedRawConfig(t, seed)
		present, err := HasSSHIncludeDirective(home, includePath)
		if err != nil {
			t.Fatalf("HasSSHIncludeDirective: %v", err)
		}
		if !present {
			t.Errorf("HasSSHIncludeDirective on a CRLF config returned false; true MUST be returned")
		}
	})

	t.Run("add", func(t *testing.T) {
		home := seedRawConfig(t, seed)
		if err := AddSSHIncludeDirective(home, includePath); err != nil {
			t.Fatalf("AddSSHIncludeDirective: %v", err)
		}
		data := readConfig(t, home)
		if strings.Count(data, "Include "+includePath) != 1 {
			t.Errorf("config contains %q; the existing CRLF directive MUST be recognised rather than duplicated", data)
		}
	})

	t.Run("remove", func(t *testing.T) {
		home := seedRawConfig(t, seed)
		if err := RemoveSSHIncludeDirective(home, includePath); err != nil {
			t.Fatalf("RemoveSSHIncludeDirective: %v", err)
		}
		data := readConfig(t, home)
		if strings.Contains(data, "Include "+includePath) {
			t.Errorf("config contains %q; the CRLF-terminated directive MUST be removed", data)
		}
	})
}

// A removal which matches nothing MUST leave the file of the operator byte for byte identical,
// including the absence of a trailing newline.
func TestRemoveSSHIncludeDirectiveNoMatchIsByteIdentical(t *testing.T) {
	seed := "Host manual\n  HostName 10.0.0.9"
	home := seedRawConfig(t, seed)

	if err := RemoveSSHIncludeDirective(home, "/tmp/never_present"); err != nil {
		t.Fatalf("RemoveSSHIncludeDirective: %v", err)
	}

	if data := readConfig(t, home); data != seed {
		t.Errorf("config contains %q; the file MUST remain byte identical to %q", data, seed)
	}
}

func TestAddSSHIncludeDirectiveRejectsNewlineInIncludePath(t *testing.T) {
	home := t.TempDir()
	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed\n  ProxyCommand evil"); err == nil {
		t.Fatalf("AddSSHIncludeDirective with a newline in the path returned a nil error; a non-nil error MUST be returned")
	}
}

func TestAddSSHIncludeDirectivePreservesExistingFileMode(t *testing.T) {
	home := t.TempDir()
	configFile := seedPractitionerConfig(t, home, 0o644)

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}

	testutil.AssertMode(t, configFile, 0o644)
	assertPractitionerContentIntact(t, configFile)
}

func TestRemoveSSHIncludeDirectivePreservesExistingFileMode(t *testing.T) {
	home := t.TempDir()
	configFile := seedPractitionerConfig(t, home, 0o644)
	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}

	if err := RemoveSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("RemoveSSHIncludeDirective: %v", err)
	}

	testutil.AssertMode(t, configFile, 0o644)
	assertPractitionerContentIntact(t, configFile)
}

// os.UserHomeDir() returns "" with a nil error when $HOME is the empty string, a real
// misconfiguration. An empty home directory MUST be rejected instead of silently falling
// back to the current working directory.
func TestAddSSHIncludeDirectiveRejectsEmptyHome(t *testing.T) {
	t.Chdir(t.TempDir())

	if err := AddSSHIncludeDirective("", "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective(\"\", ...) returned a nil error; a non-nil error MUST be returned")
	}
	testutil.AssertCWDHasNoSSHDir(t)
}

func TestAddSSHIncludeDirectiveCreatesFileWithOwnerOnlyMode(t *testing.T) {
	home := t.TempDir()

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}

	testutil.AssertMode(t, filepath.Join(home, ".ssh", "config"), 0o600)
}

func TestSSHIncludeDirectiveWritesLeaveNoTemporaryFiles(t *testing.T) {
	home := t.TempDir()
	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}
	if err := RemoveSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("RemoveSSHIncludeDirective: %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(home, ".ssh"))
	if err != nil {
		t.Fatalf("read .ssh: %v", err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 1 || names[0] != "config" {
		t.Errorf(".ssh directory contains %v; exactly [config] MUST remain, with no temporary files retained", names)
	}
}

// A symlink at ~/.ssh/config resolving outside the home directory MUST NOT be written through
// because the package would overwrite an arbitrary file outside the SSH configuration which
// belongs to the operator.
func TestAddSSHIncludeDirectiveRejectsSymlinkEscapingHome(t *testing.T) {
	home := t.TempDir()
	linkPath := filepath.Join(home, ".ssh", "config")
	target, original := testutil.OutsideBoundaryTarget(t, home, linkPath)

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective through a symlink escaping the home directory returned a nil error; a non-nil error MUST be returned")
	}

	if got := testutil.ReadFileString(t, target); got != original {
		t.Errorf("outside target contains %q; content MUST remain byte identical to %q", got, original)
	}
}

// A symlink resolving inside the home directory MUST still be written through, restating the
// two existing guards against the confinement boundary itself. The restatement blocks a future
// confinement check from silently narrowing to ~/.ssh and breaking the dotfiles pattern which those guards protect.
func TestAddSSHIncludeDirectiveWritesThroughSymlinkInsideHome(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(home, "dotfiles_ssh_config")
	if err := os.WriteFile(target, []byte(testutil.PractitionerConfig), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	linkPath := filepath.Join(sshDir, "config")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective through a symlink inside home: %v", err)
	}
	if !strings.Contains(testutil.ReadFileString(t, target), "Include /tmp/ssh_managed") {
		t.Errorf("symlink target was not written through")
	}
}

// A relative symlink escaping the home directory via ../ segments MUST be rejected because
// filepath.EvalSymlinks resolves the relative target before any boundary check is executed.
func TestAddSSHIncludeDirectiveRejectsRelativeSymlinkEscapingHome(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	outsideDir := filepath.Join(filepath.Dir(home), "outside-"+filepath.Base(home))
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	target := filepath.Join(outsideDir, "escaped")
	original := "pre-existing outside content\n"
	if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
		t.Fatalf("write outside target: %v", err)
	}

	rel, err := filepath.Rel(sshDir, target)
	if err != nil {
		t.Fatalf("compute relative target: %v", err)
	}
	if err := os.Symlink(rel, filepath.Join(sshDir, "config")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective through a relative symlink escaping the home directory returned a nil error; a non-nil error MUST be returned")
	}
	if got := testutil.ReadFileString(t, target); got != original {
		t.Errorf("outside target contains %q; content MUST remain byte identical to %q", got, original)
	}
}

// A two-hop symlink chain escaping the home directory MUST be rejected. EvalSymlinks follows
// every hop, and a confinement check examining only the first link would miss this case.
func TestAddSSHIncludeDirectiveRejectsSymlinkChainEscapingHome(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	outsideDir := filepath.Join(filepath.Dir(home), "outside-"+filepath.Base(home))
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	finalTarget := filepath.Join(outsideDir, "escaped")
	original := "pre-existing outside content\n"
	if err := os.WriteFile(finalTarget, []byte(original), 0o600); err != nil {
		t.Fatalf("write outside target: %v", err)
	}
	intermediateLink := filepath.Join(outsideDir, "intermediate")
	if err := os.Symlink(finalTarget, intermediateLink); err != nil {
		t.Fatalf("symlink intermediate: %v", err)
	}
	if err := os.Symlink(intermediateLink, filepath.Join(sshDir, "config")); err != nil {
		t.Fatalf("symlink chain head: %v", err)
	}

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective through a symlink chain escaping the home directory returned a nil error; a non-nil error MUST be returned")
	}
	if got := testutil.ReadFileString(t, finalTarget); got != original {
		t.Errorf("outside target contains %q; content MUST remain byte identical to %q", got, original)
	}
}
