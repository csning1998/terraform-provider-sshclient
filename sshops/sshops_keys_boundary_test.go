package sshops

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func skipWhenRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("a permission-denied assertion cannot hold for the root user")
	}
}

func TestGenerateKeyCreatesSSHDirectoryWithOwnerOnlyMode(t *testing.T) {
	home := t.TempDir()

	if _, err := GenerateKey(home, "id_test", "ed25519", false, discardLogger()); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	assertMode(t, filepath.Join(home, ".ssh"), 0o700)
}

func TestGenerateKeyWritesPrivateAndPublicKeyModes(t *testing.T) {
	home := t.TempDir()

	privatePath, err := GenerateKey(home, "id_test", "ed25519", false, discardLogger())
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	assertMode(t, privatePath, 0o600)
	assertMode(t, privatePath+".pub", 0o644)
}

func TestGenerateKeyOverwriteReplacesBothHalves(t *testing.T) {
	home := t.TempDir()

	firstPath, err := GenerateKey(home, "id_test", "ed25519", false, discardLogger())
	if err != nil {
		t.Fatalf("first GenerateKey: %v", err)
	}
	firstPrivate := readFileString(t, firstPath)
	firstPublic := readFileString(t, firstPath+".pub")

	if _, err := GenerateKey(home, "id_test", "ed25519", true, discardLogger()); err != nil {
		t.Fatalf("overwriting GenerateKey: %v", err)
	}

	if readFileString(t, firstPath) == firstPrivate {
		t.Errorf("private key unchanged after overwrite; fresh key material MUST be written")
	}
	if readFileString(t, firstPath+".pub") == firstPublic {
		t.Errorf("public key unchanged after overwrite; the public key MUST be regenerated alongside the private key")
	}
}

// A refused overwrite MUST leave the existing pair untouched rather than deleting one half
// before discovering the refusal.
func TestGenerateKeyRefusedOverwriteLeavesExistingPairIntact(t *testing.T) {
	home := t.TempDir()
	path, err := GenerateKey(home, "id_test", "ed25519", false, discardLogger())
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	privateBefore := readFileString(t, path)
	publicBefore := readFileString(t, path+".pub")

	if _, err := GenerateKey(home, "id_test", "ed25519", false, discardLogger()); err == nil {
		t.Fatalf("second GenerateKey call without overwrite returned a nil error; a refusal error MUST be returned")
	}

	if readFileString(t, path) != privateBefore {
		t.Errorf("private key changed after a refused overwrite")
	}
	if readFileString(t, path+".pub") != publicBefore {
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
				_, _ = GenerateKey(home, "id_test", "ed25519", true, discardLogger())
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

	if _, err := GenerateKey(home, "id_test", "dsa", false, discardLogger()); err == nil {
		t.Fatalf("GenerateKey with an unsupported algorithm returned a nil error; a non-nil error MUST be returned")
	}
	assertNoFilesUnder(t, home)
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// assertKeyPairMatches derives the public key from the private half and compares the result
// against the written .pub file, detecting halves left over from different generations.
func assertKeyPairMatches(t *testing.T, privatePath string) {
	t.Helper()
	signer, err := ssh.ParsePrivateKey([]byte(readFileString(t, privatePath)))
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	published := strings.TrimSpace(readFileString(t, privatePath+".pub"))
	derived := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if !strings.HasPrefix(published, derived) {
		t.Errorf("public key file does not match the private key; a consistent pair MUST be written")
	}
}
