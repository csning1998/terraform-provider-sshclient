package sshops

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// shrinkPollBudget scales the poll timing variables of this package down for the duration of
// one test, restoring the production values afterward for the real-budget use of every other test.
func shrinkPollBudget(t *testing.T) {
	t.Helper()
	origBudget, origDial, origInterval := PollBudget, PollDialTimeout, PollInterval
	PollBudget = 600 * time.Millisecond
	PollDialTimeout = 100 * time.Millisecond
	PollInterval = 100 * time.Millisecond
	t.Cleanup(func() {
		PollBudget, PollDialTimeout, PollInterval = origBudget, origDial, origInterval
	})
}

// The total wall-clock time of the poll loop MUST stay bounded by PollBudget plus one interval of
// slack, not by attempt count times a fixed per-attempt timeout: the original 150-attempt loop
// produced ~450s against a 150s budget documented in the schema.
func TestScanMultipleHostKeysPollRespectsWallClockBudget(t *testing.T) {
	shrinkPollBudget(t)
	addr := startSilentServer(t)

	start := time.Now()
	_, err := scanMultipleHostKeys(context.Background(), addr, true, discardLogger())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("scanMultipleHostKeys against a server that never completes the handshake returned a nil error; a non-nil error MUST be returned")
	}
	if elapsed > PollBudget+PollInterval+500*time.Millisecond {
		t.Errorf("scanMultipleHostKeys took %v against a %v budget; wall-clock time MUST stay bounded by the budget", elapsed, PollBudget)
	}
}

func TestScanMultipleHostKeysPollRespectsWallClockBudgetOnRefusedConnection(t *testing.T) {
	shrinkPollBudget(t)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()

	start := time.Now()
	_, err = scanMultipleHostKeys(context.Background(), addr, true, discardLogger())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("scanMultipleHostKeys against a closed port returned a nil error; a non-nil error MUST be returned")
	}
	if elapsed > PollBudget+PollInterval+500*time.Millisecond {
		t.Errorf("scanMultipleHostKeys took %v against a %v budget; wall-clock time MUST stay bounded by the budget", elapsed, PollBudget)
	}
}

// A reachable host MUST be reported ready on the first attempt. A regression which
// unconditionally sleeps PollInterval before returning would pass the budget test above yet
// still slow down the common case against which this test guards.
func TestScanMultipleHostKeysPollSucceedsOnFirstAttempt(t *testing.T) {
	shrinkPollBudget(t)
	addr := startHostKeyServer(t, newEd25519Signer(t))

	start := time.Now()
	_, err := scanMultipleHostKeys(context.Background(), addr, true, discardLogger())
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("scanMultipleHostKeys against a reachable server: %v", err)
	}
	if elapsed > PollDialTimeout+250*time.Millisecond {
		t.Errorf("scanMultipleHostKeys took %v to report a reachable host ready; the first attempt MUST succeed without waiting out a retry interval", elapsed)
	}
}

// Cancellation MUST unwrap to context.Canceled, letting a caller distinguish an interrupted
// apply from a genuine connectivity failure, and MUST stop within one dial attempt rather than
// running out the full poll budget.
func TestScanMultipleHostKeysPollStopsOnContextCancellation(t *testing.T) {
	shrinkPollBudget(t)
	PollBudget = 30 * time.Second // long enough that only cancellation, not the budget, could end the call
	addr := startSilentServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)

	start := time.Now()
	_, err := scanMultipleHostKeys(ctx, addr, true, discardLogger())
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v; error MUST unwrap to context.Canceled", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("scanMultipleHostKeys took %v to stop after cancellation; cancellation MUST be observed within roughly one dial attempt", elapsed)
	}
}

func TestScanMultipleHostKeysPollStopsImmediatelyWhenAlreadyCancelled(t *testing.T) {
	shrinkPollBudget(t)
	addr := startSilentServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	_, err := scanMultipleHostKeys(ctx, addr, true, discardLogger())
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v; error MUST unwrap to context.Canceled", err)
	}
	if elapsed > 200*time.Millisecond {
		t.Errorf("scanMultipleHostKeys took %v against an already-cancelled context; a cancelled context MUST be observed before any dial attempt", elapsed)
	}
}

// A cancellation encountered anywhere during ScanKnownHosts MUST be reported through errors.Is
// rather than folded into a generic per-host failure count, and MUST leave no known_hosts file
// on disk, since partial trust material on disk is worse than a plain timeout.
func TestScanKnownHostsCancellationLeavesNoFileAndReportsCancellation(t *testing.T) {
	shrinkPollBudget(t)
	PollBudget = 30 * time.Second
	home := t.TempDir()
	addr := startSilentServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)

	err := ScanKnownHosts(ctx, home, "myconfig", true, []string{addr}, discardLogger())
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v; error MUST unwrap to context.Canceled", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, ".ssh", "known_hosts_myconfig")); !os.IsNotExist(statErr) {
		t.Errorf("known_hosts file exists after cancellation, stat err = %v; no file MUST be written on a cancelled scan", statErr)
	}
}

// A large host list MUST also observe cancellation while still queued on the semaphore, not
// only mid-dial, keeping the total wait bounded regardless of catalog size.
func TestScanKnownHostsCancellationBoundsWaitAcrossLargeHostList(t *testing.T) {
	if testing.Short() {
		t.Skip("large host list is skipped under -short")
	}
	shrinkPollBudget(t)
	home := t.TempDir()
	addr := startSilentServer(t)

	hosts := make([]string, maxConcurrentScans*4)
	for i := range hosts {
		hosts[i] = addr
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)

	start := time.Now()
	err := ScanKnownHosts(ctx, home, "myconfig", true, hosts, discardLogger())
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v; error MUST unwrap to context.Canceled", err)
	}
	if elapsed > 3*time.Second {
		t.Errorf("ScanKnownHosts took %v to stop after cancellation across %d hosts; a queued host MUST also observe cancellation", elapsed, len(hosts))
	}
}

// poll=false MUST remain unaffected by the poll timing variables: a single-attempt scan carries
// none of the retry-loop changes.
func TestScanMultipleHostKeysNonPollPathUnaffectedByPollBudget(t *testing.T) {
	shrinkPollBudget(t)
	addr := startHostKeyServer(t, newEd25519Signer(t))

	line, err := scanMultipleHostKeys(context.Background(), addr, false, discardLogger())
	if err != nil {
		t.Fatalf("scanMultipleHostKeys(poll=false): %v", err)
	}
	if len(line) == 0 {
		t.Error("scanMultipleHostKeys(poll=false) returned an empty line for a reachable host")
	}
}
