package keygen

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
// prevents a torn read of the private key file written by GenerateKey within one process.
func TestGenerateKeyWritesNeverTornUnderConcurrentRewrite(t *testing.T) {
	home := t.TempDir()
	if _, err := GenerateKey(home, "id_test", "ed25519", false, testutil.DiscardLogger()); err != nil {
		t.Fatalf("seed GenerateKey: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			_, _ = GenerateKey(home, "id_test", "ed25519", true, testutil.DiscardLogger())
		}
	}()

	readErr := testutil.PollForTornRead(ctx, home, "id_test", assertCompleteOpenSSHPrivateKey)
	wg.Wait()
	if readErr != nil {
		t.Fatalf("%v", readErr)
	}
}

func assertCompleteOpenSSHPrivateKey(data []byte) error {
	s := string(data)
	if !strings.HasPrefix(s, "-----BEGIN OPENSSH PRIVATE KEY-----") || !strings.HasSuffix(s, "-----END OPENSSH PRIVATE KEY-----\n") {
		return errors.New("private key read mid-write, missing PEM delimiters: " + s)
	}
	return nil
}
