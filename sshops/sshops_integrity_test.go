package sshops

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// unreachableHosts resolve to nothing under the reserved .invalid TLD which RFC 6761 defines, failing every
// scan without depending on the port-parsing behaviour of fetchSingleHostKey.
var unreachableHosts = []string{"first.does-not-resolve.invalid", "second.does-not-resolve.invalid"}

func TestScanKnownHostsPreservesExistingFileWhenEveryHostFails(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	knownHostsFile := filepath.Join(home, ".ssh", "known_hosts_myconfig")
	trusted := "trusted.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterialHere\n"
	if err := os.WriteFile(knownHostsFile, []byte(trusted), 0o600); err != nil {
		t.Fatalf("write trusted fixture: %v", err)
	}

	err := ScanKnownHosts(context.Background(), home, "myconfig", false, unreachableHosts, StreamLogger{Out: io.Discard, ErrOut: io.Discard})
	if err == nil {
		t.Fatalf("ScanKnownHosts with unreachable hosts returned a nil error; a non-nil error MUST be returned")
	}

	data, readErr := os.ReadFile(knownHostsFile)
	if readErr != nil {
		t.Fatalf("read known_hosts after failed scan: %v", readErr)
	}
	if string(data) != trusted {
		t.Errorf("known_hosts after a failed scan contains %q; the previously trusted content %q MUST be preserved", string(data), trusted)
	}
}

func TestScanKnownHostsCreatesNoFileWhenEveryHostFails(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	err := ScanKnownHosts(context.Background(), home, "myconfig", false, unreachableHosts, StreamLogger{Out: io.Discard, ErrOut: io.Discard})
	if err == nil {
		t.Fatalf("ScanKnownHosts with unreachable hosts returned a nil error; a non-nil error MUST be returned")
	}

	entries, readErr := os.ReadDir(sshDir)
	if readErr != nil {
		t.Fatalf("read .ssh: %v", readErr)
	}
	for _, entry := range entries {
		t.Errorf("failed scan left %q behind; the .ssh directory MUST remain untouched", entry.Name())
	}
}

func TestAddSSHIncludeDirectiveConcurrentCallsPreserveEveryLine(t *testing.T) {
	home := t.TempDir()
	const callers = 32

	runConcurrently(t, callers, func(i int) {
		if err := AddSSHIncludeDirective(home, fmt.Sprintf("/tmp/ssh_config_%02d", i)); err != nil {
			t.Errorf("AddSSHIncludeDirective(%d): %v", i, err)
		}
	})

	present := includeLines(t, home)
	for i := 0; i < callers; i++ {
		want := fmt.Sprintf("Include /tmp/ssh_config_%02d", i)
		if !present[want] {
			t.Errorf("%q is absent after %d concurrent calls; every caller's line MUST be retained", want, callers)
		}
	}
}

func TestConcurrentAddAndRemoveSSHIncludeDirectiveConvergeToExpectedSet(t *testing.T) {
	home := t.TempDir()
	const pairs = 16

	for i := 0; i < pairs; i++ {
		if err := AddSSHIncludeDirective(home, fmt.Sprintf("/tmp/ssh_stale_%02d", i)); err != nil {
			t.Fatalf("seed AddSSHIncludeDirective(%d): %v", i, err)
		}
	}

	runConcurrently(t, pairs*2, func(i int) {
		var err error
		if i < pairs {
			err = RemoveSSHIncludeDirective(home, fmt.Sprintf("/tmp/ssh_stale_%02d", i))
		} else {
			err = AddSSHIncludeDirective(home, fmt.Sprintf("/tmp/ssh_fresh_%02d", i-pairs))
		}
		if err != nil {
			t.Errorf("concurrent call %d: %v", i, err)
		}
	})

	present := includeLines(t, home)
	for i := 0; i < pairs; i++ {
		stale := fmt.Sprintf("Include /tmp/ssh_stale_%02d", i)
		if present[stale] {
			t.Errorf("%q survived its concurrent removal", stale)
		}
		fresh := fmt.Sprintf("Include /tmp/ssh_fresh_%02d", i)
		if !present[fresh] {
			t.Errorf("%q absent after its concurrent addition", fresh)
		}
	}
}

func TestAddSSHIncludeDirectivePreservesExistingFileMode(t *testing.T) {
	home := t.TempDir()
	configFile := seedPractitionerConfig(t, home, 0o644)

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}

	assertMode(t, configFile, 0o644)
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

	assertMode(t, configFile, 0o644)
	assertPractitionerContentIntact(t, configFile)
}

func TestAddSSHIncludeDirectiveCreatesFileWithOwnerOnlyMode(t *testing.T) {
	home := t.TempDir()

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}

	assertMode(t, filepath.Join(home, ".ssh", "config"), 0o600)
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
	sort.Strings(names)
	if len(names) != 1 || names[0] != "config" {
		t.Errorf(".ssh directory contains %v; exactly [config] MUST remain, with no temporary files retained", names)
	}
}

// runConcurrently releases every caller from one barrier to maximise interleaving of the
// read-modify-write sequences under test.
func runConcurrently(t *testing.T, callers int, fn func(i int)) {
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

func includeLines(t *testing.T, home string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	present := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" {
			present[line] = true
		}
	}
	return present
}

const practitionerConfig = "Host manual\n  HostName 10.0.0.9\n  User operator\n"

func seedPractitionerConfig(t *testing.T, home string, mode os.FileMode) string {
	t.Helper()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	configFile := filepath.Join(sshDir, "config")
	if err := os.WriteFile(configFile, []byte(practitionerConfig), mode); err != nil {
		t.Fatalf("write practitioner config: %v", err)
	}
	if err := os.Chmod(configFile, mode); err != nil {
		t.Fatalf("chmod practitioner config: %v", err)
	}
	return configFile
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("mode of %s is %04o; mode MUST be %04o", path, got, want)
	}
}

func assertPractitionerContentIntact(t *testing.T, configFile string) {
	t.Helper()
	data, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(string(data), practitionerConfig) {
		t.Errorf("config contains %q; the practitioner's own block %q MUST be retained verbatim", string(data), practitionerConfig)
	}
}
