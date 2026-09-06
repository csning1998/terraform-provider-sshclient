package sshops

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The self-deadlock in round one was a reentrancy defect: a lock held once, then acquired again
// before release. Every public entry point touching ~/.ssh/config MUST complete within a
// generous bound, catching a future reentrant withConfigLock loudly rather than hanging.
func TestConfigLockEntryPointsCompleteWithinTimeout(t *testing.T) {
	const timeout = 5 * time.Second

	cases := map[string]func(home string) error{
		"add":    func(home string) error { return AddSSHIncludeDirective(home, "/tmp/ssh_managed") },
		"remove": func(home string) error { return RemoveSSHIncludeDirective(home, "/tmp/ssh_managed") },
		"has": func(home string) error {
			_, err := HasSSHIncludeDirective(home, "/tmp/ssh_managed")
			return err
		},
	}

	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			done := make(chan error, 1)
			go func() { done <- call(home) }()

			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			case <-time.After(timeout):
				t.Fatalf("%s did not return within %s; reentrant lock acquisition MUST NOT occur", name, timeout)
			}
		})
	}
}

// TestConcurrentAddAndRemoveConvergesAcrossManyRounds uses a higher round count
// than the baseline convergence test to expose rare thread interleavings in the
// lock or read-modify-write sequence that low-iteration runs risk missing.
func TestConcurrentAddAndRemoveConvergesAcrossManyRounds(t *testing.T) {
	const (
		rounds = 30
		pairs  = 8
	)

	for round := 0; round < rounds; round++ {
		runIncludeConvergenceRound(t, t.TempDir(), pairs, round)
	}
}

// runIncludeConvergenceRound exercises one round of the convergence claim. runConcurrently
// races RemoveSSHIncludeDirective against AddSSHIncludeDirective on the shared config file.
// The result settles to exactly the expected set.
func runIncludeConvergenceRound(t *testing.T, home string, pairs, round int) {
	t.Helper()
	seedStaleIncludeDirectives(t, home, pairs, round)

	runConcurrently(t, pairs*2, func(i int) {
		if err := mutateIncludeDirectiveConcurrently(home, pairs, i); err != nil {
			t.Errorf("round %d: concurrent call %d: %v", round, i, err)
		}
	})

	assertConvergedIncludeSet(t, home, pairs, round)
}

func seedStaleIncludeDirectives(t *testing.T, home string, pairs, round int) {
	t.Helper()
	for i := 0; i < pairs; i++ {
		if err := AddSSHIncludeDirective(home, fmt.Sprintf("/tmp/ssh_stale_%02d", i)); err != nil {
			t.Fatalf("round %d: seed AddSSHIncludeDirective(%d): %v", round, i, err)
		}
	}
}

// mutateIncludeDirectiveConcurrently removes stale entry i when i is below pairs, and adds fresh
// entry i-pairs when i reaches pairs or above. runConcurrently races the removal against the addition.
func mutateIncludeDirectiveConcurrently(home string, pairs, i int) error {
	if i < pairs {
		return RemoveSSHIncludeDirective(home, fmt.Sprintf("/tmp/ssh_stale_%02d", i))
	}
	return AddSSHIncludeDirective(home, fmt.Sprintf("/tmp/ssh_fresh_%02d", i-pairs))
}

func assertConvergedIncludeSet(t *testing.T, home string, pairs, round int) {
	t.Helper()
	present := includeLines(t, home)
	for i := 0; i < pairs; i++ {
		if present["Include /tmp/ssh_stale_"+fmt.Sprintf("%02d", i)] {
			t.Fatalf("round %d: stale entry %02d survived its concurrent removal", round, i)
		}
		if !present["Include /tmp/ssh_fresh_"+fmt.Sprintf("%02d", i)] {
			t.Fatalf("round %d: fresh entry %02d absent after its concurrent addition", round, i)
		}
	}
}

// A block which the operator wrote by hand MUST survive every concurrent mutation byte for
// byte, not merely remain present in some reordered form.
func TestPractitionerContentSurvivesConcurrentIncludeMutation(t *testing.T) {
	home := t.TempDir()
	sshDir := home + "/.ssh"
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(sshDir+"/config", []byte(practitionerConfig), 0o600); err != nil {
		t.Fatalf("seed practitioner config: %v", err)
	}

	const callers = 24
	runConcurrently(t, callers, func(i int) {
		path := fmt.Sprintf("/tmp/ssh_managed_%02d", i)
		if err := AddSSHIncludeDirective(home, path); err != nil {
			t.Errorf("AddSSHIncludeDirective(%d): %v", i, err)
			return
		}
		if err := RemoveSSHIncludeDirective(home, path); err != nil {
			t.Errorf("RemoveSSHIncludeDirective(%d): %v", i, err)
		}
	})

	data := readConfig(t, home)
	if !strings.Contains(data, practitionerConfig) {
		t.Errorf("config contains %q; the practitioner's own block %q MUST be retained verbatim", data, practitionerConfig)
	}
}
