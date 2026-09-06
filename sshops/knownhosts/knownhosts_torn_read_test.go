package knownhosts

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// A reader observing a file mid-write, absent atomic replacement, sees either nothing, a
// partial prefix, or a mix of two versions. This assertion confirms AtomicWriteFile itself
// prevents a torn read of known_hosts_<name> written by ScanKnownHosts within one process.
func TestScanKnownHostsWritesNeverTornUnderConcurrentRewrite(t *testing.T) {
	home := t.TempDir()
	addr := startHostKeyServer(t, newEd25519Signer(t))
	if err := ScanKnownHosts(context.Background(), home, "myconfig", false, []string{addr}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger()); err != nil {
		t.Fatalf("seed ScanKnownHosts: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			_ = ScanKnownHosts(context.Background(), home, "myconfig", false, []string{addr}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
		}
	}()

	readErr := testutil.PollForTornRead(ctx, home, "known_hosts_myconfig", assertCompleteKnownHostsLine)
	wg.Wait()
	if readErr != nil {
		t.Fatalf("%v", readErr)
	}
}

func assertCompleteKnownHostsLine(data []byte) error {
	s := string(data)
	if !strings.HasSuffix(s, "\n") {
		return errors.New("known_hosts read mid-write, missing its trailing newline: " + s)
	}
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) != 3 {
		return errors.New("known_hosts read mid-write, wrong field count: " + s)
	}
	return nil
}
