package knownhosts

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// unreachableHosts resolve to nothing under the reserved .invalid TLD which RFC 6761 defines, failing every
// scan without depending on the port-parsing behaviour of fetchSingleHostKey.
var unreachableHosts = []string{"first.does-not-resolve.invalid", "second.does-not-resolve.invalid"}

func TestScanKnownHostsPreservesExistingFileWhenEveryHostFails(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	knownHostsFile := filepath.Join(home, ".ssh", "known_hosts_myconfig")
	trusted := "trusted.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterialHere\n"
	if err := os.WriteFile(knownHostsFile, []byte(trusted), 0o600); err != nil {
		t.Fatalf("write trusted fixture: %v", err)
	}

	err := ScanKnownHosts(context.Background(), home, "myconfig", false, unreachableHosts, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
	if err == nil {
		t.Fatalf("ScanKnownHosts with unreachable hosts returned a nil error; a non-nil error MUST be returned")
	}

	data, readErr := os.ReadFile(knownHostsFile)
	if readErr != nil {
		t.Fatalf("read known_hosts after failed scan: %v", readErr)
	}
	if string(data) != trusted {
		t.Errorf("known_hosts after a failed scan contains %q; the previously trusted content %q MUST be preserved", string(data), trusted)
	}
}

func TestScanKnownHostsCreatesNoFileWhenEveryHostFails(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	err := ScanKnownHosts(context.Background(), home, "myconfig", false, unreachableHosts, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
	if err == nil {
		t.Fatalf("ScanKnownHosts with unreachable hosts returned a nil error; a non-nil error MUST be returned")
	}

	entries, readErr := os.ReadDir(sshDir)
	if readErr != nil {
		t.Fatalf("read .ssh: %v", readErr)
	}
	for _, entry := range entries {
		t.Errorf("failed scan left %q behind; the .ssh directory MUST remain untouched", entry.Name())
	}
}

// os.UserHomeDir() returns "" with a nil error when $HOME is the empty string, a real
// misconfiguration. An empty home directory MUST be rejected instead of silently falling
// back to the current working directory.
func TestScanKnownHostsRejectsEmptyHome(t *testing.T) {
	t.Chdir(t.TempDir())
	addr := startHostKeyServer(t, newEd25519Signer(t))

	if err := ScanKnownHosts(context.Background(), "", "myconfig", false, []string{addr}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger()); err == nil {
		t.Fatalf("ScanKnownHosts(\"\", ...) returned a nil error; a non-nil error MUST be returned")
	}
	testutil.AssertCWDHasNoSSHDir(t)
}

// Validation MUST precede the scan. Asserting only that an error surfaces would pass while
// the scan itself fails for an unrelated reason, hiding the traversal defect from a later
// reader.
func TestScanKnownHostsRejectsTraversalInConfigName(t *testing.T) {
	for _, configName := range []string{"../escaped", "sub/escaped", ""} {
		t.Run(configName, func(t *testing.T) {
			home := t.TempDir()
			addr := startHostKeyServer(t, newEd25519Signer(t))

			err := ScanKnownHosts(context.Background(), home, configName, false, []string{addr}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
			if err == nil {
				t.Fatalf("ScanKnownHosts(configName=%q) returned a nil error; a non-nil error MUST be returned", configName)
			}
			if !strings.Contains(err.Error(), "config name") {
				t.Errorf("error returned %q; a config name validation error MUST be raised before scanning", err.Error())
			}
			testutil.AssertNoFilesUnder(t, home)
		})
	}
}
