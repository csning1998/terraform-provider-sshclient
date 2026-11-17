package include

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

func TestAddSSHIncludeDirectiveConcurrentCallsPreserveEveryLine(t *testing.T) {
	home := t.TempDir()
	const callers = 32

	testutil.RunConcurrently(t, callers, func(i int) {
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

	testutil.RunConcurrently(t, pairs*2, func(i int) {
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

// TestConcurrentAddAndRemoveConvergesAcrossManyRounds uses a higher round count
// than the baseline convergence test to expose rare thread interleavings in the
// lock or read-modify-write sequence which low-iteration runs risk missing.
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

	testutil.RunConcurrently(t, pairs*2, func(i int) {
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
	if err := os.WriteFile(sshDir+"/config", []byte(testutil.PractitionerConfig), 0o600); err != nil {
		t.Fatalf("seed practitioner config: %v", err)
	}

	const callers = 24
	testutil.RunConcurrently(t, callers, func(i int) {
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
	if !strings.Contains(data, testutil.PractitionerConfig) {
		t.Errorf("config contains %q; the block written by the practitioner MUST be retained verbatim, want %q", data, testutil.PractitionerConfig)
	}
}

// The self-deadlock in round one was a reentrancy defect: a lock acquired once, then acquired again
// before release. Every public entry point touching ~/.ssh/config MUST complete within a
// generous bound, catching a future reentrant lock acquisition loudly rather than hanging.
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

const (
	envCrossProcessHome  = "SSHOPS_TEST_CROSS_PROCESS_HOME"
	envCrossProcessIndex = "SSHOPS_TEST_CROSS_PROCESS_INDEX"
	envCrossProcessStart = "SSHOPS_TEST_CROSS_PROCESS_START"
)

// TestAddSSHIncludeDirectiveAcrossProcessesPreservesEveryLine models two terraform processes
// applying different layers against one ~/.ssh/config, the case which an in-process mutex
// cannot cover.
func TestAddSSHIncludeDirectiveAcrossProcessesPreservesEveryLine(t *testing.T) {
	if os.Getenv(envCrossProcessHome) != "" {
		t.Skip("executing as the spawned helper")
	}

	home := t.TempDir()
	seedBulkConfig(t, home)

	const writers = 8
	start := time.Now().Add(500 * time.Millisecond).UnixNano()
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			runCrossProcessWriter(t, home, i, start)
		}(i)
	}
	wg.Wait()

	present := includeLines(t, home)
	for i := 0; i < writers; i++ {
		want := fmt.Sprintf("Include /tmp/ssh_process_%02d", i)
		if !present[want] {
			t.Errorf("%q is absent; every concurrent process's line MUST be retained", want)
		}
	}
}

// TestCrossProcessHelperAddsInclude performs one addition on behalf of the parent test and
// exits. The guard keeps the helper inert during an ordinary package run.
func TestCrossProcessHelperAddsInclude(t *testing.T) {
	home := os.Getenv(envCrossProcessHome)
	if home == "" {
		t.Skip("helper invoked outside its parent test")
	}

	startNanos, err := strconv.ParseInt(os.Getenv(envCrossProcessStart), 10, 64)
	if err != nil {
		t.Fatalf("parse start time: %v", err)
	}
	time.Sleep(time.Until(time.Unix(0, startNanos)))

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_process_"+os.Getenv(envCrossProcessIndex)); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}
}

func runCrossProcessWriter(t *testing.T, home string, index int, startNanos int64) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestCrossProcessHelperAddsInclude")
	cmd.Env = append(os.Environ(),
		envCrossProcessHome+"="+home,
		envCrossProcessIndex+"="+fmt.Sprintf("%02d", index),
		envCrossProcessStart+"="+strconv.FormatInt(startNanos, 10),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("helper %d: %v\n%s", index, err, out)
	}
}

// seedBulkConfig widens the read-modify-write window. Unsynchronised writers therefore overlap
// by design rather than by scheduling luck.
func seedBulkConfig(t *testing.T, home string) {
	t.Helper()
	sshDir := home + "/.ssh"
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	var bulk strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&bulk, "Host filler-%05d\n  HostName 10.0.0.1\n", i)
	}
	if err := os.WriteFile(sshDir+"/config", []byte(bulk.String()), 0o600); err != nil {
		t.Fatalf("write bulk config: %v", err)
	}
}
