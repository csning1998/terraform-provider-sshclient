package fsops

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func countLockEntries() int {
	n := 0
	PathLocks.Range(func(_, _ any) bool {
		n++
		return true
	})
	return n
}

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

	// Delay lets churners contend against the active lock before release.
	time.Sleep(20 * time.Millisecond)
	atomic.StoreInt32(&holderActive, 0)
	unlock()
	wg.Wait()

	if atomic.LoadInt32(&violation) != 0 {
		t.Fatalf("a churning caller acquired path while the stable holder still held it")
	}
}

func TestLockForPathMapReturnsToBaselineAfterRelease(t *testing.T) {
	// Unique paths per run prevent leaked entries from masking regressions across repeated -count invocations.
	prefix := t.TempDir()
	before := countLockEntries()

	const distinctPaths = 64
	for i := 0; i < distinctPaths; i++ {
		unlock := LockForPath(fmt.Sprintf("%s/distinct-path-%d", prefix, i))
		unlock()
	}

	after := countLockEntries()
	if after != before {
		t.Errorf("PathLocks holds %d entries after release; entry count MUST return to the baseline %d observed before this test's paths were acquired", after, before)
	}
}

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
		t.Fatal("goroutine holding a distinct path never entered its critical section; a lock on a different path MUST NOT block it")
	}
	close(release)
	wg.Wait()
}
