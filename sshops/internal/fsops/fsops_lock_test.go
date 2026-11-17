package fsops

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countLockEntries counts the current size of PathLocks, exercising the same package-level
// state LockForPath itself mutates.
func countLockEntries() int {
	n := 0
	PathLocks.Range(func(_, _ any) bool {
		n++
		return true
	})
	return n
}

// One holder at a time, finding cf64638f. A future reference-counted LockForPath could delete
// an entry while another goroutine still owns its old mutex. Two holders would therefore
// lock different instances for one path. The assertion below counts simultaneous holders directly.
func TestLockForPathAllowsOnlyOneHolderAtATime(t *testing.T) {
	const (
		rounds  = 50
		callers = 16
	)
	path := t.TempDir() + "/shared-path"

	for round := 0; round < rounds; round++ {
		var current int32
		var maxObserved int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				unlock := LockForPath(path)
				n := atomic.AddInt32(&current, 1)
				for {
					m := atomic.LoadInt32(&maxObserved)
					if n <= m || atomic.CompareAndSwapInt32(&maxObserved, m, n) {
						break
					}
				}
				atomic.AddInt32(&current, -1)
				unlock()
			}()
		}
		close(start)
		wg.Wait()

		if maxObserved > 1 {
			t.Fatalf("round %d observed %d simultaneous holders of one path; at most 1 holder MUST exist", round, maxObserved)
		}
	}
}

// Churn against a stable holder, finding cf64638f. One goroutine keeps a path locked while many
// others repeatedly acquire and release that same path. A naive reference count reaching
// zero while the path is locked would let a churning caller acquire a second, different mutex instance.
func TestLockForPathChurnDoesNotBreakAStableHolder(t *testing.T) {
	path := t.TempDir() + "/shared-path"
	var holderActive int32
	var violation int32

	unlock := LockForPath(path)
	atomic.StoreInt32(&holderActive, 1)

	var wg sync.WaitGroup
	const churners = 32
	for i := 0; i < churners; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				u := LockForPath(path)
				if atomic.LoadInt32(&holderActive) == 1 {
					atomic.StoreInt32(&violation, 1)
				}
				u()
			}
		}()
	}

	// A brief delay lets churners contend against the acquired lock rather than racing to start
	// after release.
	time.Sleep(20 * time.Millisecond)
	atomic.StoreInt32(&holderActive, 0)
	unlock()
	wg.Wait()

	if atomic.LoadInt32(&violation) != 0 {
		t.Fatalf("a churning caller acquired path while the stable holder still had it locked")
	}
}

// The map shrinks, finding cf64638f directly. PathLocks never deletes an entry today. This
// test is its reproduction. After a bounded number of distinct paths are acquired and
// released, the entry count MUST return to its starting value.
func TestLockForPathMapReturnsToBaselineAfterRelease(t *testing.T) {
	// Every path used in this test MUST be unique to this invocation. A fixed literal would
	// collide with its own leaked entry across repeated -count runs in one process, masking
	// the bug because LockForPath in a later run would find the prior leak already in place.
	prefix := t.TempDir()
	before := countLockEntries()

	const distinctPaths = 64
	for i := 0; i < distinctPaths; i++ {
		unlock := LockForPath(fmt.Sprintf("%s/distinct-path-%d", prefix, i))
		unlock()
	}

	after := countLockEntries()
	if after != before {
		t.Errorf("PathLocks contains %d entries after release; entry count MUST return to the baseline %d observed before this test's paths were acquired", after, before)
	}
}

// Distinct paths do not serialise, the inverse of finding cf64638f. A repair collapsing to one
// global mutex would destroy the concurrency on which ScanKnownHosts depends. Two goroutines
// locking different paths MUST be inside their critical sections at the same time.
func TestLockForPathDistinctPathsRunConcurrently(t *testing.T) {
	pathA := t.TempDir() + "/path-a"
	pathB := t.TempDir() + "/path-b"

	bothInside := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		unlock := LockForPath(pathA)
		defer unlock()
		bothInside <- struct{}{}
		<-release
	}()

	unlock := LockForPath(pathB)
	defer unlock()

	select {
	case <-bothInside:
	case <-time.After(2 * time.Second):
		t.Fatal("goroutine locking a distinct path never entered its critical section; a lock on a different path MUST NOT block it")
	}
	close(release)
	wg.Wait()
}
