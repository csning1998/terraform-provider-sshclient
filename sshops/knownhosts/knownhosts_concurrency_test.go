package knownhosts

import (
	"context"
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// ScanKnownHosts acquires its semaphore inside each goroutine after wg.Add and go func have
// already executed. Goroutine creation remains unbounded and spawns one goroutine per host on a
// large list, which runtime.NumGoroutine() measures externally.
func TestScanKnownHostsDoesNotSpawnOneGoroutinePerHost(t *testing.T) {
	if testing.Short() {
		t.Skip("goroutine-count sampling is skipped under -short")
	}
	home := t.TempDir()
	const n = 2000
	hosts := make([]string, n)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("127.0.0.1:%d", 20000+i)
	}

	baseline := runtime.NumGoroutine()
	var peak int64
	stop := make(chan struct{})
	sampleDone := make(chan struct{})
	go func() {
		defer close(sampleDone)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if n := int64(runtime.NumGoroutine()); n > atomic.LoadInt64(&peak) {
					atomic.StoreInt64(&peak, n)
				}
			}
		}
	}()

	_ = ScanKnownHosts(context.Background(), home, "myconfig", false, hosts, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
	close(stop)
	<-sampleDone

	spike := int(atomic.LoadInt64(&peak)) - baseline
	if spike > maxConcurrentScans*4 {
		t.Errorf("goroutine count spiked by %d above baseline while scanning %d hosts; goroutine count MUST remain bounded near maxConcurrentScans (%d) rather than spawning one goroutine per host", spike, n, maxConcurrentScans)
	}
}

// A slot leaked on an early return would deadlock a later call needing more than
// maxConcurrentScans slots. The unconditional defer releasing sem today is why this assertion
// passes. A future repair moving where the semaphore is acquired MUST NOT reintroduce the leak.
func TestScanKnownHostsSemaphoreNotLeakedAfterPartialFailure(t *testing.T) {
	home := t.TempDir()
	reachable := startHostKeyServer(t, newEd25519Signer(t))
	hosts := []string{"127.0.0.1:1", reachable}
	if err := ScanKnownHosts(context.Background(), home, "first", false, hosts, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger()); err == nil {
		t.Fatalf("ScanKnownHosts with one unreachable host returned a nil error; a non-nil error MUST be returned")
	}

	moreHosts := make([]string, maxConcurrentScans+8)
	for i := range moreHosts {
		moreHosts[i] = reachable
	}
	done := make(chan error, 1)
	go func() {
		done <- ScanKnownHosts(context.Background(), home, "second", false, moreHosts, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ScanKnownHosts after a partial failure: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ScanKnownHosts hung; the semaphore MUST be released after the earlier partial failure")
	}
}
