package sshops

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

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
		t.Skip("running as the spawned helper")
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

// seedBulkConfig widens the read-modify-write window, letting unsynchronised writers overlap
// by design rather than by scheduling luck.
func seedBulkConfig(t *testing.T, home string) {
	t.Helper()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	var bulk strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&bulk, "Host filler-%05d\n  HostName 10.0.0.1\n", i)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(bulk.String()), 0o600); err != nil {
		t.Fatalf("write bulk config: %v", err)
	}
}
