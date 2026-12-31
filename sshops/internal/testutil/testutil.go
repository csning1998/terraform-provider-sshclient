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

const PractitionerConfig = "Host manual\n  HostName 10.0.0.9\n  User operator\n"

func DiscardLogger() logging.StreamLogger {
	return logging.StreamLogger{Out: io.Discard, ErrOut: io.Discard}
}

func LoggerTo(out, errOut io.Writer) logging.StreamLogger {
	return logging.StreamLogger{Out: out, ErrOut: errOut}
}

func SkipWhenRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("a permission-denied assertion cannot apply to the root user")
	}
}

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

func ReadFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// PollForTornRead treats os.ErrNotExist after a prior successful read as an atomic replacement failure.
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
