package sshops

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// os.UserHomeDir() returns "" with a nil error when $HOME is the empty string, a real
// misconfiguration. No function in this package validates the home directory as non-empty.
// An empty home directory MUST be rejected instead of silently falling back to the CWD.

func TestAddSSHIncludeDirectiveRejectsEmptyHome(t *testing.T) {
	t.Chdir(t.TempDir())

	if err := AddSSHIncludeDirective("", "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective(\"\", ...) returned a nil error; a non-nil error MUST be returned")
	}
	assertCWDHasNoSSHDir(t)
}

func TestGenerateKeyRejectsEmptyHome(t *testing.T) {
	t.Chdir(t.TempDir())

	if _, err := GenerateKey("", "id_test", "ed25519", false, discardLogger()); err == nil {
		t.Fatalf("GenerateKey(\"\", ...) returned a nil error; a non-nil error MUST be returned")
	}
	assertCWDHasNoSSHDir(t)
}

func TestScanKnownHostsRejectsEmptyHome(t *testing.T) {
	t.Chdir(t.TempDir())
	addr := startHostKeyServer(t, newEd25519Signer(t))

	if err := ScanKnownHosts(context.Background(), "", "myconfig", false, []string{addr}, discardLogger()); err == nil {
		t.Fatalf("ScanKnownHosts(\"\", ...) returned a nil error; a non-nil error MUST be returned")
	}
	assertCWDHasNoSSHDir(t)
}

func TestWriteHostConfigRejectsEmptyHome(t *testing.T) {
	t.Chdir(t.TempDir())
	spec := HostConfigSpec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}

	if _, err := WriteHostConfig("", "cluster", spec); err == nil {
		t.Fatalf("WriteHostConfig(\"\", ...) returned a nil error; a non-nil error MUST be returned")
	}
	assertCWDHasNoSSHDir(t)
}

func assertCWDHasNoSSHDir(t *testing.T) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(wd, ".ssh")); statErr == nil {
		t.Errorf("%s/.ssh was created; an empty home directory MUST be rejected before any write into the working directory", wd)
	}
}
