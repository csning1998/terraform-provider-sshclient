package knownhosts

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// shrunkPollTiming returns a budget, dial timeout, and interval scaled down for the duration
// of one test. A poll-path test therefore remains fast without depending on the production defaults
// sshops.go assigns to PollBudget, PollDialTimeout, and PollInterval.
func shrunkPollTiming() (budget, dial, interval time.Duration) {
	return 600 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond
}

// The total wall-clock time of the poll loop MUST remain bounded by the budget plus one interval
// of slack, not by attempt count times a fixed per-attempt timeout: the original 150-attempt
// loop produced ~450s against a 150s budget documented in the schema.
func TestScanMultipleHostKeysPollRespectsWallClockBudget(t *testing.T) {
	budget, dial, interval := shrunkPollTiming()
	addr := startSilentServer(t)

	start := time.Now()
	_, err := ScanHostKey(context.Background(), addr, true, budget, dial, interval, testutil.DiscardLogger())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("ScanHostKey against a server which never completes the handshake returned a nil error; a non-nil error MUST be returned")
	}
	if elapsed > budget+interval+500*time.Millisecond {
		t.Errorf("ScanHostKey took %v against a %v budget; wall-clock time MUST remain bounded by the budget", elapsed, budget)
	}
}

func TestScanMultipleHostKeysPollRespectsWallClockBudgetOnRefusedConnection(t *testing.T) {
	budget, dial, interval := shrunkPollTiming()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()

	start := time.Now()
	_, err = ScanHostKey(context.Background(), addr, true, budget, dial, interval, testutil.DiscardLogger())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("ScanHostKey against a closed port returned a nil error; a non-nil error MUST be returned")
	}
	if elapsed > budget+interval+500*time.Millisecond {
		t.Errorf("ScanHostKey took %v against a %v budget; wall-clock time MUST remain bounded by the budget", elapsed, budget)
	}
}

// A reachable host MUST be reported ready on the first attempt. A regression which
// unconditionally sleeps the interval before returning would pass the budget test above yet
// still slow down the common case against which this test guards.
func TestScanMultipleHostKeysPollSucceedsOnFirstAttempt(t *testing.T) {
	budget, dial, interval := shrunkPollTiming()
	addr := startHostKeyServer(t, newEd25519Signer(t))

	start := time.Now()
	_, err := ScanHostKey(context.Background(), addr, true, budget, dial, interval, testutil.DiscardLogger())
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("ScanHostKey against a reachable server: %v", err)
	}
	if elapsed > dial+250*time.Millisecond {
		t.Errorf("ScanHostKey took %v to report a reachable host ready; the first attempt MUST succeed without waiting out a retry interval", elapsed)
	}
}

// Cancellation MUST unwrap to context.Canceled. A caller therefore distinguishes an interrupted
// apply from a genuine connectivity failure. Cancellation MUST also stop within one dial
// attempt rather than exhausting the full poll budget.
func TestScanMultipleHostKeysPollStopsOnContextCancellation(t *testing.T) {
	_, dial, interval := shrunkPollTiming()
	budget := 30 * time.Second // long enough for only cancellation to end the call
	addr := startSilentServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)

	start := time.Now()
	_, err := ScanHostKey(ctx, addr, true, budget, dial, interval, testutil.DiscardLogger())
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v; error MUST unwrap to context.Canceled", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("ScanHostKey took %v to stop after cancellation; cancellation MUST be observed within roughly one dial attempt", elapsed)
	}
}

func TestScanMultipleHostKeysPollStopsImmediatelyWhenAlreadyCancelled(t *testing.T) {
	budget, dial, interval := shrunkPollTiming()
	addr := startSilentServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	_, err := ScanHostKey(ctx, addr, true, budget, dial, interval, testutil.DiscardLogger())
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v; error MUST unwrap to context.Canceled", err)
	}
	if elapsed > 200*time.Millisecond {
		t.Errorf("ScanHostKey took %v against an already-cancelled context; a cancelled context MUST be observed before any dial attempt", elapsed)
	}
}

// A cancellation encountered anywhere during ScanKnownHosts MUST be reported through errors.Is
// rather than folded into a generic per-host failure count, and MUST leave no known_hosts file
// on disk, since partial trust material on disk is worse than a plain timeout.
func TestScanKnownHostsCancellationLeavesNoFileAndReportsCancellation(t *testing.T) {
	_, dial, interval := shrunkPollTiming()
	budget := 30 * time.Second
	home := t.TempDir()
	addr := startSilentServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)

	err := ScanKnownHosts(ctx, home, "myconfig", true, []string{addr}, budget, dial, interval, testutil.DiscardLogger())
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v; error MUST unwrap to context.Canceled", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, ".ssh", "known_hosts_myconfig")); !os.IsNotExist(statErr) {
		t.Errorf("known_hosts file exists after cancellation, stat err = %v; no file MUST be written on a cancelled scan", statErr)
	}
}

// A large host list MUST also observe cancellation while still queued on the semaphore, not
// only mid-dial. The total wait therefore remains bounded regardless of catalog size.
func TestScanKnownHostsCancellationBoundsWaitAcrossLargeHostList(t *testing.T) {
	if testing.Short() {
		t.Skip("large host list is skipped under -short")
	}
	budget, dial, interval := shrunkPollTiming()
	home := t.TempDir()
	addr := startSilentServer(t)

	hosts := make([]string, maxConcurrentScans*4)
	for i := range hosts {
		hosts[i] = addr
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)

	start := time.Now()
	err := ScanKnownHosts(ctx, home, "myconfig", true, hosts, budget, dial, interval, testutil.DiscardLogger())
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v; error MUST unwrap to context.Canceled", err)
	}
	if elapsed > 3*time.Second {
		t.Errorf("ScanKnownHosts took %v to stop after cancellation across %d hosts; a queued host MUST also observe cancellation", elapsed, len(hosts))
	}
}

// poll=false MUST remain unaffected by the poll timing values: a single-attempt scan is
// unaffected by the retry-loop changes.
func TestScanMultipleHostKeysNonPollPathUnaffectedByPollBudget(t *testing.T) {
	budget, dial, interval := shrunkPollTiming()
	addr := startHostKeyServer(t, newEd25519Signer(t))

	line, err := ScanHostKey(context.Background(), addr, false, budget, dial, interval, testutil.DiscardLogger())
	if err != nil {
		t.Fatalf("ScanHostKey(poll=false): %v", err)
	}
	if len(line) == 0 {
		t.Error("ScanHostKey(poll=false) returned an empty line for a reachable host")
	}
}
