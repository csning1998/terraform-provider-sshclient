package hostconfig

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
// prevents a torn read of ssh_<config_name> written by Write within one process.
func TestWriteHostConfigWritesNeverTornUnderConcurrentRewrite(t *testing.T) {
	home := t.TempDir()
	spec := Spec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}
	if _, err := Write(home, "cluster", spec); err != nil {
		t.Fatalf("seed Write: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			_, _ = Write(home, "cluster", spec)
		}
	}()

	readErr := testutil.PollForTornRead(ctx, home, "ssh_cluster", assertCompleteHostConfigBlock)
	wg.Wait()
	if readErr != nil {
		t.Fatalf("%v", readErr)
	}
}

func assertCompleteHostConfigBlock(data []byte) error {
	s := string(data)
	if !strings.Contains(s, "Host node-0") || !strings.HasSuffix(s, "\n\n") {
		return errors.New("ssh_cluster read mid-write, incomplete block: " + s)
	}
	return nil
}
