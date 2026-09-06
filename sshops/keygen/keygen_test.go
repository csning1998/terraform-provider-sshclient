package keygen

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/fsops"
	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/logging"
)

func TestExpandHome(t *testing.T) {
	cases := []struct {
		path, home, want string
	}{
		{"~/.ssh/known_hosts", "/home/tester", "/home/tester/.ssh/known_hosts"},
		{"/absolute/path", "/home/tester", "/absolute/path"},
		{"relative/path", "/home/tester", "relative/path"},
		{"~", "/home/tester", "~"},
		{"~otheruser/foo", "/home/tester", "~otheruser/foo"},
	}
	for _, tc := range cases {
		if got := fsops.ExpandTildePath(tc.home, tc.path); got != tc.want {
			t.Errorf("ExpandTildePath(%q, %q) returned %q; %q MUST be returned", tc.home, tc.path, got, tc.want)
		}
	}
}

func TestKeyExists(t *testing.T) {
	if KeyExists("") {
		t.Error("KeyExists(\"\") returned true; false MUST be returned")
	}

	dir := t.TempDir()
	missing := filepath.Join(dir, "nope")
	if KeyExists(missing) {
		t.Errorf("KeyExists(%q) returned true; false MUST be returned", missing)
	}

	present := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(present, []byte("fake"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if !KeyExists(present) {
		t.Errorf("KeyExists(%q) returned false; true MUST be returned", present)
	}
}

func TestGenerateKeyRefusesOverwriteByDefault(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	existing := filepath.Join(home, ".ssh", "id_ed25519_test")
	if err := os.WriteFile(existing, []byte("fake"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	if _, err := GenerateKey(home, "id_ed25519_test", "ed25519", false, logging.StreamLogger{Out: io.Discard, ErrOut: io.Discard}); err == nil {
		t.Error("GenerateKey over an existing key without overwrite returned a nil error; an error MUST be returned")
	}
}

func TestGenerateKeyWritesValidOpenSSHFiles(t *testing.T) {
	home := t.TempDir()

	privPath, err := GenerateKey(home, "id_ed25519_test", "ed25519", false, logging.StreamLogger{Out: io.Discard, ErrOut: io.Discard})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	if _, err := os.Stat(privPath); err != nil {
		t.Errorf("private key not written at %s: %v", privPath, err)
	}
	pubData, err := os.ReadFile(privPath + ".pub")
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	if len(pubData) == 0 {
		t.Error("public key file is empty")
	}

	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("private key mode is %v; mode MUST be 0600", info.Mode().Perm())
	}
}

func TestGenerateKeyOverwriteReplacesExistingKey(t *testing.T) {
	home := t.TempDir()
	keyName := "id_ed25519_overwrite"
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	privPath := filepath.Join(home, ".ssh", keyName)
	if err := os.WriteFile(privPath, []byte("not a real key"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	gotPath, err := GenerateKey(home, keyName, "ed25519", true, logging.StreamLogger{Out: io.Discard, ErrOut: io.Discard})
	if err != nil {
		t.Fatalf("GenerateKey(overwrite=true): %v", err)
	}
	if gotPath != privPath {
		t.Errorf("GenerateKey returned %q; %q MUST be returned", gotPath, privPath)
	}

	privData, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	if _, err := ssh.ParseRawPrivateKey(privData); err != nil {
		t.Errorf("overwritten private key is not a valid OpenSSH PEM: %v", err)
	}
	if _, err := ssh.ParsePrivateKey(privData); err != nil {
		t.Errorf("overwritten private key does not parse as ssh.Signer: %v", err)
	}

	pubData, err := os.ReadFile(privPath + ".pub")
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	pubKey, comment, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	if pubKey.Type() != "ssh-ed25519" {
		t.Errorf("public key type is %q; type MUST be ssh-ed25519", pubKey.Type())
	}
	if comment != keyName {
		t.Errorf("public key comment is %q; comment MUST equal %q", comment, keyName)
	}
}

func TestGenerateKeyCreatesMissingSSHDir(t *testing.T) {
	home := t.TempDir() // .ssh is NOT pre-created

	privPath, err := GenerateKey(home, "id_ed25519_nodir", "ed25519", false, logging.StreamLogger{Out: io.Discard, ErrOut: io.Discard})
	if err != nil {
		t.Fatalf("GenerateKey with no pre-existing .ssh dir: %v", err)
	}
	if _, err := os.Stat(privPath); err != nil {
		t.Errorf("private key not written at %s: %v", privPath, err)
	}
}

func TestGenerateKeyEmptyAlgorithmDefaultsToEd25519(t *testing.T) {
	home := t.TempDir()

	privPath, err := GenerateKey(home, "id_default", "", false, logging.StreamLogger{Out: io.Discard, ErrOut: io.Discard})
	if err != nil {
		t.Fatalf("GenerateKey with empty algorithm: %v", err)
	}
	privData, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(privData)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	if signer.PublicKey().Type() != "ssh-ed25519" {
		t.Errorf("key type is %q; type MUST be ssh-ed25519", signer.PublicKey().Type())
	}
}

func TestGenerateKeyRSA(t *testing.T) {
	home := t.TempDir()

	privPath, err := GenerateKey(home, "id_rsa_test", "rsa", false, logging.StreamLogger{Out: io.Discard, ErrOut: io.Discard})
	if err != nil {
		t.Fatalf("GenerateKey(rsa): %v", err)
	}
	privData, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(privData)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	if signer.PublicKey().Type() != "ssh-rsa" {
		t.Errorf("key type is %q; type MUST be ssh-rsa", signer.PublicKey().Type())
	}
}

func TestGenerateKeyUnsupportedAlgorithm(t *testing.T) {
	home := t.TempDir()

	_, err := GenerateKey(home, "id_bad_algo", "dsa", false, logging.StreamLogger{Out: io.Discard, ErrOut: io.Discard})
	if err == nil {
		t.Fatal("GenerateKey with an unsupported algorithm returned a nil error; an error MUST be returned")
	}
	if _, statErr := os.Stat(filepath.Join(home, ".ssh", "id_bad_algo")); !os.IsNotExist(statErr) {
		t.Errorf("key file should not exist after unsupported-algorithm error, stat err = %v", statErr)
	}
}
