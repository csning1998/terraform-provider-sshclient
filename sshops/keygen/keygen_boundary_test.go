package keygen

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// os.UserHomeDir() returns "" with a nil error when $HOME is the empty string, a real
// misconfiguration. An empty home directory MUST be rejected instead of silently falling
// back to the current working directory.
func TestGenerateKeyRejectsEmptyHome(t *testing.T) {
	t.Chdir(t.TempDir())

	if _, err := GenerateKey("", "id_test", "ed25519", false, testutil.DiscardLogger()); err == nil {
		t.Fatalf("GenerateKey(\"\", ...) returned a nil error; a non-nil error MUST be returned")
	}
	testutil.AssertCWDHasNoSSHDir(t)
}

func TestGenerateKeyRejectsTraversalInKeyName(t *testing.T) {
	for _, keyName := range []string{"../escaped", "sub/escaped", ""} {
		t.Run(keyName, func(t *testing.T) {
			home := t.TempDir()
			if path, err := GenerateKey(home, keyName, "ed25519", false, testutil.DiscardLogger()); err == nil {
				t.Fatalf("GenerateKey(keyName=%q) returned (%q, nil); a non-nil error MUST be returned", keyName, path)
			}
		})
	}
}

// GenerateKey writes a private key and a public key as two separate operations. A failure
// between the two writes MUST NOT leave the key pair partial. The resulting
// delete-and-regenerate cycle would install an untrusted key in the remote.
func TestGenerateKeyLeavesNoPartialPairWhenPublicKeyWriteFails(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// A directory occupying the public key path forces the second write to fail.
	if err := os.Mkdir(filepath.Join(sshDir, "id_test.pub"), 0o700); err != nil {
		t.Fatalf("mkdir public key placeholder: %v", err)
	}

	if _, err := GenerateKey(home, "id_test", "ed25519", false, testutil.DiscardLogger()); err == nil {
		t.Fatalf("GenerateKey with an unwritable public key path returned a nil error; a non-nil error MUST be returned")
	}
	if _, err := os.Stat(filepath.Join(sshDir, "id_test")); err == nil {
		t.Errorf("private key survived a failed public key write; no partial pair MUST be retained")
	}
}

func TestGenerateKeyCreatesSSHDirectoryWithOwnerOnlyMode(t *testing.T) {
	home := t.TempDir()

	if _, err := GenerateKey(home, "id_test", "ed25519", false, testutil.DiscardLogger()); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	testutil.AssertMode(t, filepath.Join(home, ".ssh"), 0o700)
}

func TestGenerateKeyWritesPrivateAndPublicKeyModes(t *testing.T) {
	home := t.TempDir()

	privatePath, err := GenerateKey(home, "id_test", "ed25519", false, testutil.DiscardLogger())
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	testutil.AssertMode(t, privatePath, 0o600)
	testutil.AssertMode(t, privatePath+".pub", 0o644)
}

func TestGenerateKeyOverwriteReplacesBothHalves(t *testing.T) {
	home := t.TempDir()

	firstPath, err := GenerateKey(home, "id_test", "ed25519", false, testutil.DiscardLogger())
	if err != nil {
		t.Fatalf("first GenerateKey: %v", err)
	}
	firstPrivate := testutil.ReadFileString(t, firstPath)
	firstPublic := testutil.ReadFileString(t, firstPath+".pub")

	if _, err := GenerateKey(home, "id_test", "ed25519", true, testutil.DiscardLogger()); err != nil {
		t.Fatalf("overwriting GenerateKey: %v", err)
	}

	if testutil.ReadFileString(t, firstPath) == firstPrivate {
		t.Errorf("private key unchanged after overwrite; fresh key material MUST be written")
	}
	if testutil.ReadFileString(t, firstPath+".pub") == firstPublic {
		t.Errorf("public key unchanged after overwrite; the public key MUST be regenerated alongside the private key")
	}
}

// A refused overwrite MUST leave the existing pair untouched rather than deleting one half
// before discovering the refusal.
func TestGenerateKeyRefusedOverwriteLeavesExistingPairIntact(t *testing.T) {
	home := t.TempDir()
	path, err := GenerateKey(home, "id_test", "ed25519", false, testutil.DiscardLogger())
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	privateBefore := testutil.ReadFileString(t, path)
	publicBefore := testutil.ReadFileString(t, path+".pub")

	if _, err := GenerateKey(home, "id_test", "ed25519", false, testutil.DiscardLogger()); err == nil {
		t.Fatalf("second GenerateKey call without overwrite returned a nil error; a refusal error MUST be returned")
	}

	if testutil.ReadFileString(t, path) != privateBefore {
		t.Errorf("private key changed after a refused overwrite")
	}
	if testutil.ReadFileString(t, path+".pub") != publicBefore {
		t.Errorf("public key changed after a refused overwrite")
	}
}

// Terraform applies resource instances in parallel. Two instances naming the same key MUST NOT
// interleave into a private key and a public key drawn from different keypairs. Repeated rounds
// keep the assertion deterministic rather than dependent on one scheduling outcome.
func TestGenerateKeyConcurrentSameNameYieldsMatchingPair(t *testing.T) {
	const (
		rounds  = 25
		callers = 8
	)

	for round := 0; round < rounds; round++ {
		home := t.TempDir()
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _ = GenerateKey(home, "id_test", "ed25519", true, testutil.DiscardLogger())
			}()
		}
		close(start)
		wg.Wait()

		if t.Failed() {
			t.Fatalf("mismatched pair observed in round %d", round)
		}
		assertKeyPairMatches(t, filepath.Join(home, ".ssh", "id_test"))
	}
}

func TestGenerateKeyRejectsUnsupportedAlgorithmBeforeWriting(t *testing.T) {
	home := t.TempDir()

	if _, err := GenerateKey(home, "id_test", "dsa", false, testutil.DiscardLogger()); err == nil {
		t.Fatalf("GenerateKey with an unsupported algorithm returned a nil error; a non-nil error MUST be returned")
	}
	testutil.AssertNoFilesUnder(t, home)
}

// assertKeyPairMatches derives the public key from the private half and compares the result
// against the written .pub file, detecting halves left over from different generations.
func assertKeyPairMatches(t *testing.T, privatePath string) {
	t.Helper()
	signer, err := ssh.ParsePrivateKey([]byte(testutil.ReadFileString(t, privatePath)))
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	published := strings.TrimSpace(testutil.ReadFileString(t, privatePath+".pub"))
	derived := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if !strings.HasPrefix(published, derived) {
		t.Errorf("public key file does not match the private key; a consistent pair MUST be written")
	}
}
