package sshops

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countLockEntries counts pathLocks' current size, exercising the same package-level state
// lockForPath itself mutates. No exported seam is required for this measurement because a test
// file sharing package sshops already has direct access to the unexported map.
func countLockEntries() int {
	n := 0
	pathLocks.Range(func(_, _ any) bool {
		n++
		return true
	})
	return n
}

// One holder at a time, finding cf64638f. A future reference-counted lockForPath could delete
// an entry while another goroutine still holds its old mutex, letting two holders lock
// different instances for one path. The assertion below counts simultaneous holders directly.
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
				unlock := lockForPath(path)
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

// Churn against a stable holder, finding cf64638f. One goroutine holds a path while many
// others repeatedly acquire and release that same path. A naive reference count reaching
// zero mid-hold would let a churning caller acquire a second, different mutex instance.
func TestLockForPathChurnDoesNotBreakAStableHolder(t *testing.T) {
	path := t.TempDir() + "/shared-path"
	var holderActive int32
	var violation int32

	unlock := lockForPath(path)
	atomic.StoreInt32(&holderActive, 1)

	var wg sync.WaitGroup
	const churners = 32
	for i := 0; i < churners; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				u := lockForPath(path)
				if atomic.LoadInt32(&holderActive) == 1 {
					atomic.StoreInt32(&violation, 1)
				}
				u()
			}
		}()
	}

	// A brief delay lets churners contend against the held lock rather than racing to start
	// after release.
	time.Sleep(20 * time.Millisecond)
	atomic.StoreInt32(&holderActive, 0)
	unlock()
	wg.Wait()

	if atomic.LoadInt32(&violation) != 0 {
		t.Fatalf("a churning caller acquired path while the stable holder still held it")
	}
}

// The map shrinks, finding cf64638f directly. pathLocks never deletes an entry today. This
// test is its reproduction. After a bounded number of distinct paths are acquired and
// released, the entry count MUST return to its starting value.
func TestLockForPathMapReturnsToBaselineAfterRelease(t *testing.T) {
	// Every path used in this test MUST be unique to this invocation. A fixed literal would
	// collide with its own leaked entry across repeated -count runs in one process, masking
	// the bug because lockForPath in a later run would find the prior leak already in place.
	prefix := t.TempDir()
	before := countLockEntries()

	const distinctPaths = 64
	for i := 0; i < distinctPaths; i++ {
		unlock := lockForPath(fmt.Sprintf("%s/distinct-path-%d", prefix, i))
		unlock()
	}

	after := countLockEntries()
	if after != before {
		t.Errorf("pathLocks holds %d entries after release; entry count MUST return to the baseline %d observed before this test's paths were acquired", after, before)
	}
}

// Distinct paths do not serialise, the inverse of finding cf64638f. A repair collapsing to one
// global mutex would destroy the concurrency on which ScanKnownHosts depends. Two goroutines
// holding different paths MUST be inside their critical sections at the same time.
func TestLockForPathDistinctPathsRunConcurrently(t *testing.T) {
	pathA := t.TempDir() + "/path-a"
	pathB := t.TempDir() + "/path-b"

	bothInside := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		unlock := lockForPath(pathA)
		defer unlock()
		bothInside <- struct{}{}
		<-release
	}()

	unlock := lockForPath(pathB)
	defer unlock()

	select {
	case <-bothInside:
	case <-time.After(2 * time.Second):
		t.Fatal("goroutine holding a distinct path never entered its critical section; a lock on a different path MUST NOT block it")
	}
	close(release)
	wg.Wait()
}
