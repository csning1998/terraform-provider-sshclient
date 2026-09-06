// Package testutil provides test fixtures shared across every sshops subpackage test suite:
// a discard logger, permission-mode and empty-tree assertions, and a concurrent-caller barrier.
package testutil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/logging"
)

// PractitionerConfig is a config block an operator plausibly wrote by hand. Tests across
// packages use PractitionerConfig to assert that a write preserves content the package
// itself did not generate.
const PractitionerConfig = "Host manual\n  HostName 10.0.0.9\n  User operator\n"

// DiscardLogger returns a logging.Logger which discards every message.
func DiscardLogger() logging.StreamLogger {
	return logging.StreamLogger{Out: io.Discard, ErrOut: io.Discard}
}

// LoggerTo returns a logging.Logger which routes Info/Step/Task/Warn/OK messages to out and
// Error messages to errOut. A test inspects what each stream received through out and errOut.
func LoggerTo(out, errOut io.Writer) logging.StreamLogger {
	return logging.StreamLogger{Out: out, ErrOut: errOut}
}

// SkipWhenRoot skips t, because a permission-denied assertion cannot apply to the root user.
func SkipWhenRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("a permission-denied assertion cannot apply to the root user")
	}
}

// AssertMode fails t unless the file at path carries permission bits want.
func AssertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("mode of %s is %04o; mode MUST be %04o", path, got, want)
	}
}

// AssertNoFilesUnder fails t if home contains any regular file.
func AssertNoFilesUnder(t *testing.T, home string) {
	t.Helper()
	err := filepath.WalkDir(home, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			t.Errorf("rejected call wrote %q; nothing MUST be written", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", home, err)
	}
}

// OutsideBoundaryTarget seeds a file outside the home directory and a symlink at linkPath
// pointing at the seeded file. The pair models an attacker-controlled or stale link escaping
// a confinement boundary.
func OutsideBoundaryTarget(t *testing.T, home, linkPath string) (target string, original string) {
	t.Helper()
	outsideDir := filepath.Join(filepath.Dir(home), "outside-"+filepath.Base(home))
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	target = filepath.Join(outsideDir, "escaped")
	original = "pre-existing outside content\n"
	if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
		t.Fatalf("write outside target: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o700); err != nil {
		t.Fatalf("mkdir link parent: %v", err)
	}
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	return target, original
}

// AssertCWDHasNoSSHDir fails t if the current working directory carries a .ssh subdirectory.
// That subdirectory signals that a call meant to reject an empty home directory wrote into
// the working directory instead.
func AssertCWDHasNoSSHDir(t *testing.T) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(wd, ".ssh")); statErr == nil {
		t.Errorf("%s/.ssh was created; an empty home directory MUST be rejected before any write into the working directory", wd)
	}
}

// ReadFileString reads path and fails t on any error.
func ReadFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// PollForTornRead reads path under home/.ssh until ctx expires and applies assert to each
// successful read. ENOENT is expected only before the first write lands. Atomic replacement
// never unlinks the target, and an absent-after-present transition counts as a failure.
func PollForTornRead(ctx context.Context, home, name string, assert func(data []byte) error) error {
	sshDir := home + "/.ssh"
	seenPresent := false
	for ctx.Err() == nil {
		data, err := os.ReadFile(sshDir + "/" + name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if seenPresent {
					return errFileDisappearedAfterPresent(name)
				}
				continue
			}
			return err
		}
		seenPresent = true
		if err := assert(data); err != nil {
			return err
		}
	}
	return nil
}

func errFileDisappearedAfterPresent(name string) error {
	return fmt.Errorf("%s disappeared after being observed present; atomic replacement MUST NOT unlink the target", name)
}

// RunConcurrently releases every caller from one barrier to maximise interleaving of the
// read-modify-write sequences under test.
func RunConcurrently(t *testing.T, callers int, fn func(i int)) {
	t.Helper()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			fn(i)
		}(i)
	}
	close(start)
	wg.Wait()
}
