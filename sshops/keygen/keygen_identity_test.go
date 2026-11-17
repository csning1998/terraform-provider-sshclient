package keygen

import (
	"os"
	"path/filepath"
	"testing"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// IdentityKeyAlgorithm supports ImportState, which MUST NOT guess an algorithm because
// algorithm declares RequiresReplace: a wrong guess would destroy and regenerate a keypair
// still installed on remote hosts on the very next plan.
func TestIdentityKeyAlgorithmDetectsFromPublicKeyType(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if _, err := GenerateKey(home, "id_ed25519_algo", "ed25519", false, testutil.DiscardLogger()); err != nil {
		t.Fatalf("seed ed25519 key: %v", err)
	}
	if _, err := GenerateKey(home, "id_rsa_algo", "rsa", false, testutil.DiscardLogger()); err != nil {
		t.Fatalf("seed rsa key: %v", err)
	}

	algo, priv, pub, err := IdentityKeyAlgorithm(home, "id_ed25519_algo")
	if err != nil {
		t.Fatalf("IdentityKeyAlgorithm(ed25519): %v", err)
	}
	if algo != "ed25519" {
		t.Errorf("algorithm = %q; %q MUST be returned", algo, "ed25519")
	}
	if priv != filepath.Join(home, ".ssh", "id_ed25519_algo") {
		t.Errorf("private key path = %q; MUST equal the resolved key path", priv)
	}
	if pub != priv+".pub" {
		t.Errorf("public key path = %q; MUST equal the private key path with .pub appended", pub)
	}

	algo, _, _, err = IdentityKeyAlgorithm(home, "id_rsa_algo")
	if err != nil {
		t.Fatalf("IdentityKeyAlgorithm(rsa): %v", err)
	}
	if algo != "rsa" {
		t.Errorf("algorithm = %q; %q MUST be returned", algo, "rsa")
	}
}

func TestIdentityKeyAlgorithmRejectsMissingPrivateKey(t *testing.T) {
	home := t.TempDir()
	if _, _, _, err := IdentityKeyAlgorithm(home, "absent"); err == nil {
		t.Fatal("IdentityKeyAlgorithm with an absent private key returned a nil error; a non-nil error MUST be returned")
	}
}

func TestIdentityKeyAlgorithmRejectsMissingPublicKey(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_orphan"), []byte("private only"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if _, _, _, err := IdentityKeyAlgorithm(home, "id_orphan"); err == nil {
		t.Fatal("IdentityKeyAlgorithm with a missing public key returned a nil error; a non-nil error MUST be returned")
	}
}

func TestIdentityKeyAlgorithmRejectsUnparsablePublicKey(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_bad"), []byte("private"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_bad.pub"), []byte("not a public key"), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if _, _, _, err := IdentityKeyAlgorithm(home, "id_bad"); err == nil {
		t.Fatal("IdentityKeyAlgorithm with an unparsable public key returned a nil error; a non-nil error MUST be returned")
	}
}

// A name containing a path separator or a "." or ".." segment would let the import ID inside
// ImportState escape home/.ssh through filepath.Join, the same class of defect ValidateName
// already blocks for GenerateKey and ScanKnownHosts.
func TestIdentityKeyAlgorithmRejectsPathEscapingNames(t *testing.T) {
	home := t.TempDir()
	cases := []string{"../outside", "sub/dir", "sub\\dir", ".", "..", ""}
	for _, name := range cases {
		if _, _, _, err := IdentityKeyAlgorithm(home, name); err == nil {
			t.Errorf("IdentityKeyAlgorithm(%q) returned a nil error; a non-nil error MUST be returned", name)
		}
	}
}
