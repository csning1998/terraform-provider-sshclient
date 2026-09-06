package verify

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/logging"
)

func seedSSHConfigFile(t *testing.T, name, content string) string {
	t.Helper()
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, name), []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return home
}

// Without a UserKnownHostsFile directive the known hosts path remains empty and os.Stat("")
// fails, rendering the diagnostic "Known hosts file not found at " with no path. The operator
// MUST be told which directive is absent rather than shown a path-less diagnostic.
func TestVerifyConnectivityNamesTheMissingKnownHostsDirective(t *testing.T) {
	home := seedSSHConfigFile(t, "ssh_myconfig", "Host node-0\n  HostName 10.0.0.1\n  User operator\n")

	var out, errOut bytes.Buffer
	err := VerifyConnectivity(home, logging.StreamLogger{Out: &out, ErrOut: &errOut})
	if err == nil {
		t.Fatalf("VerifyConnectivity on a config lacking UserKnownHostsFile returned a nil error; a non-nil error MUST be returned")
	}

	combined := out.String() + errOut.String()
	if strings.Contains(combined, "Known hosts file not found at \n") {
		t.Errorf("output reports an empty known hosts path; the absent directive MUST be named instead:\n%s", combined)
	}
	if !strings.Contains(combined, "UserKnownHostsFile") {
		t.Errorf("output reads %q; output MUST name the UserKnownHostsFile directive", combined)
	}
}

// bufio.Scanner stops at its 64 KiB token limit and reports the truncation only through
// scanner.Err(). Leaving scanner.Err() unchecked causes VerifyConnectivity to examine a
// silently truncated host list while reporting a misleading known hosts failure.
func TestVerifyConnectivityReportsOversizedConfigLine(t *testing.T) {
	oversized := strings.Repeat("x", 128*1024)
	content := "# " + oversized + "\nHost node-0\n  HostName 10.0.0.1\n  UserKnownHostsFile /dev/null\n"
	home := seedSSHConfigFile(t, "ssh_myconfig", content)

	var out, errOut bytes.Buffer
	err := VerifyConnectivity(home, logging.StreamLogger{Out: &out, ErrOut: &errOut})
	if err == nil {
		t.Fatalf("VerifyConnectivity on an unreadable config returned a nil error; a non-nil error MUST be returned")
	}
	if !strings.Contains(err.Error(), "ssh_myconfig") {
		t.Errorf("error reads %q; the error MUST attribute the read failure to ssh_myconfig", err.Error())
	}
}

func TestVerifyConnectivityWarnsOnConfigWithoutHostBlocks(t *testing.T) {
	home := seedSSHConfigFile(t, "ssh_myconfig", "UserKnownHostsFile /dev/null\n")

	var out, errOut bytes.Buffer
	_ = VerifyConnectivity(home, logging.StreamLogger{Out: &out, ErrOut: &errOut})

	combined := out.String() + errOut.String()
	if !strings.Contains(combined, "No hosts found") {
		t.Errorf("output reads %q; the empty host list MUST be reported", combined)
	}
}
