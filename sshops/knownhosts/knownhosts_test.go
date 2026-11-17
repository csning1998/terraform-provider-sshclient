package knownhosts

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// testBudget, testDialTimeout, and testInterval mirror the production defaults sshops.go
// assigns to PollBudget, PollDialTimeout, and PollInterval. A test which does not exercise
// the poll path itself passes a realistic budget without depending on the facade.
const (
	testBudget      = 150 * time.Second
	testDialTimeout = 2 * time.Second
	testInterval    = 1 * time.Second
)

func TestScanKnownHostsNoHostsErrors(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	err := ScanKnownHosts(context.Background(), home, "myconfig", false, nil, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
	if err == nil || !strings.Contains(err.Error(), "no hosts provided") {
		t.Fatalf("ScanKnownHosts with no hosts returned %v; an error containing \"no hosts provided\" MUST be returned", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, ".ssh", "known_hosts_myconfig")); !os.IsNotExist(statErr) {
		t.Errorf("known_hosts file should not be created when no hosts provided, stat err = %v", statErr)
	}
}

func TestScanKnownHostsUnreachableHostsFail(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	configName := "myconfig"
	knownHostsFile := filepath.Join(home, ".ssh", "known_hosts_"+configName)
	// Asserts that ScanKnownHosts leaves a previously trusted known_hosts file untouched when
	// every host fails because a partial result overwriting the file would lose trusted keys.
	trusted := "trusted.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterialHere\n"
	if err := os.WriteFile(knownHostsFile, []byte(trusted), 0o600); err != nil {
		t.Fatalf("write trusted fixture: %v", err)
	}

	hosts := []string{"127.0.0.1:1", "does-not-resolve.invalid.test"}
	start := time.Now()
	err := ScanKnownHosts(context.Background(), home, configName, false, hosts, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
	elapsed := time.Since(start)

	if err == nil || !strings.Contains(err.Error(), "hosts failed to initialize SSH") {
		t.Fatalf("ScanKnownHosts with unreachable hosts returned %v; an error containing \"hosts failed to initialize SSH\" MUST be returned", err)
	}
	if !strings.Contains(err.Error(), "2 hosts failed") {
		t.Errorf("error message is %q; the failure count MUST be 2", err.Error())
	}
	if elapsed > 8*time.Second {
		t.Errorf("ScanKnownHosts took %v; elapsed time MUST remain well under the 5s per-host timeout because hosts scan concurrently", elapsed)
	}

	data, err := os.ReadFile(knownHostsFile)
	if err != nil {
		t.Fatalf("read known_hosts file: %v", err)
	}
	if string(data) != trusted {
		t.Errorf("known_hosts file contains %q; the previously trusted content %q MUST be preserved", string(data), trusted)
	}
}

// TestFetchHostKeyFailsFastOnUnreachableHost excludes poll=true execution to prevent
// 150-second retry timeouts. Core key retrieval logic is evaluated under poll=false.
func TestFetchHostKeyFailsFastOnUnreachableHost(t *testing.T) {
	done := make(chan struct{})
	var key string
	var err error
	go func() {
		key, err = fetchSingleHostKey(context.Background(), "127.0.0.1", 500*time.Millisecond)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fetchSingleHostKey did not return within bound; fetchSingleHostKey MUST fail fast on connection refused or timeout")
	}

	if err == nil {
		t.Errorf("fetchSingleHostKey(127.0.0.1) returned (%q, nil); a non-nil error MUST be returned because nothing listens on port 22 in this sandbox", key)
	}
}

func TestScanHostKeysWrapsFetchFailure(t *testing.T) {
	var out, errOut bytes.Buffer
	line, err := ScanHostKey(context.Background(), "127.0.0.1", false, testBudget, testDialTimeout, testInterval, testutil.LoggerTo(&out, &errOut))
	if err == nil {
		t.Fatalf("ScanHostKey(127.0.0.1, poll=false) returned (%v, nil); a non-nil error MUST be returned", line)
	}
	if line != nil {
		t.Errorf("ScanHostKey returned non-nil bytes on failure: %q", line)
	}
	if !strings.Contains(out.String(), "Failed to scan") {
		t.Errorf("out contains %q; out MUST contain the \"Failed to scan\" Warn message", out.String())
	}
}

// Omits fetchSingleHostKey success path validation to avoid root privilege constraints on TCP port 22.
func TestKnownHostsLineFormat(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}

	cases := [][]string{
		{"host1"},
		{"host1", "10.0.0.1", "host1.example.com"},
	}
	for _, addrs := range cases {
		assertKnownHostsLineFormat(t, addrs, sshPub)
	}
}

func assertKnownHostsLineFormat(t *testing.T, addrs []string, sshPub ssh.PublicKey) {
	t.Helper()
	line := formatKnownHostsLine(addrs, sshPub)
	if !strings.HasSuffix(line, "\n") {
		t.Fatalf("formatKnownHostsLine(%v) returned %q; a trailing newline MUST terminate the line", addrs, line)
	}

	trimmed := strings.TrimSuffix(line, "\n")
	assertKnownHostsLineFields(t, addrs, sshPub, trimmed)

	_, parsedAddrs, parsedKey, _, _, err := ssh.ParseKnownHosts([]byte(line))
	if err != nil {
		t.Fatalf("ParseKnownHosts(%q): %v", line, err)
	}
	if len(parsedAddrs) != len(addrs) {
		t.Errorf("ParseKnownHosts returned addrs %v; addrs MUST equal %v", parsedAddrs, addrs)
	}
	if parsedKey.Type() != sshPub.Type() || string(parsedKey.Marshal()) != string(sshPub.Marshal()) {
		t.Errorf("ParseKnownHosts key does not match original public key")
	}
}

func assertKnownHostsLineFields(t *testing.T, addrs []string, sshPub ssh.PublicKey, trimmed string) {
	t.Helper()
	if strings.HasSuffix(trimmed, " ") {
		t.Errorf("formatKnownHostsLine(%v) returned %q; no trailing space MUST precede the newline", addrs, trimmed)
	}
	if strings.Count(trimmed, "\n") != 0 {
		t.Errorf("formatKnownHostsLine(%v) contains more than one line: %q", addrs, trimmed)
	}

	fields := strings.SplitN(trimmed, " ", 3)
	if len(fields) != 3 {
		t.Fatalf("formatKnownHostsLine(%v) returned %q; the line MUST contain exactly 3 space-separated fields", addrs, trimmed)
	}
	wantAddr := strings.Join(addrs, ",")
	if fields[0] != wantAddr {
		t.Errorf("address field is %q; field MUST equal %q", fields[0], wantAddr)
	}
	if fields[1] != sshPub.Type() {
		t.Errorf("type field is %q; field MUST equal %q", fields[1], sshPub.Type())
	}
	wantKey := base64.StdEncoding.EncodeToString(sshPub.Marshal())
	if fields[2] != wantKey {
		t.Errorf("key field is %q; field MUST equal %q", fields[2], wantKey)
	}
}
