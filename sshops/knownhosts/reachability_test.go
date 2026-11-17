package knownhosts

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// syncBuffer serializes concurrent writes. WaitForHostsReachable logs from one goroutine per
// host, and bytes.Buffer alone is not safe for concurrent use.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestWaitForHostsReachableNoHostsErrors mirrors the empty-input contract of ScanKnownHosts.
func TestWaitForHostsReachableNoHostsErrors(t *testing.T) {
	err := WaitForHostsReachable(context.Background(), nil, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
	if err == nil || !strings.Contains(err.Error(), "no hosts provided") {
		t.Fatalf("WaitForHostsReachable with no hosts returned %v; an error containing \"no hosts provided\" MUST be returned", err)
	}
}

// TestWaitForHostsReachableSucceedsAgainstReachableHosts confirms the success path returns nil
// once every host completes an SSH handshake, regardless of duplicate entries in the list.
func TestWaitForHostsReachableSucceedsAgainstReachableHosts(t *testing.T) {
	budget, dial, interval := shrunkPollTiming()
	addr := startHostKeyServer(t, newEd25519Signer(t))

	err := WaitForHostsReachable(context.Background(), []string{addr, addr}, budget, dial, interval, testutil.DiscardLogger())
	if err != nil {
		t.Fatalf("WaitForHostsReachable against reachable hosts: %v", err)
	}
}

// TestWaitForHostsReachableAggregatedErrorNamesFailedHosts reproduces the review finding that
// the aggregated error surfaces only a failure count. The message MUST name the failed host,
// letting a caller distinguish a DNS failure from a handshake timeout or a refused connection.
func TestWaitForHostsReachableAggregatedErrorNamesFailedHosts(t *testing.T) {
	budget, dial, interval := shrunkPollTiming()
	okAddr := startHostKeyServer(t, newEd25519Signer(t))
	const badHost = "127.0.0.1:1"

	err := WaitForHostsReachable(context.Background(), []string{okAddr, badHost}, budget, dial, interval, testutil.DiscardLogger())
	if err == nil {
		t.Fatal("WaitForHostsReachable with one failing host returned nil; an error MUST be returned")
	}
	if !strings.Contains(err.Error(), badHost) {
		t.Errorf("error %q does not name %q; the aggregated error MUST identify which host failed", err.Error(), badHost)
	}
}

// TestWaitForHostsReachableCancellationMarksUnlaunchedHostsFailed reproduces the review finding
// that a host whose goroutine never launched keeps a nil errs entry, indistinguishable from
// success. maxConcurrentScans silent hosts occupy every semaphore slot, forcing the extra hosts.
func TestWaitForHostsReachableCancellationMarksUnlaunchedHostsFailed(t *testing.T) {
	addr := startSilentServer(t)
	const extra = 2
	total := maxConcurrentScans + extra
	hosts := make([]string, total)
	for i := range hosts {
		hosts[i] = addr
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)

	var out, errOut syncBuffer
	err := WaitForHostsReachable(ctx, hosts, 5*time.Second, 300*time.Millisecond, 100*time.Millisecond, testutil.LoggerTo(&out, &errOut))
	if err == nil {
		t.Fatal("WaitForHostsReachable with a cancelled context returned nil; an error MUST be returned")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v; error MUST unwrap to context.Canceled", err)
	}

	got := strings.Count(errOut.String(), "Timed out waiting for "+addr)
	if got != total {
		t.Errorf("errOut logged %d failures out of %d hosts; every host MUST be reported once the wait is cancelled, including a host whose dial never started", got, total)
	}
}
