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

func shrunkPollTiming() (budget, dial, interval time.Duration) {
	return 600 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond
}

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

func TestScanMultipleHostKeysPollStopsOnContextCancellation(t *testing.T) {
	_, dial, interval := shrunkPollTiming()
	budget := 30 * time.Second // exceeds the wait bound to ensure cancellation terminates the call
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
