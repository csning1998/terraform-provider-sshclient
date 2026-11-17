package knownhosts

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// startSilentServer accepts connections and never speaks the SSH protocol. The server models a
// port kept open by an unrelated service or a host mid-boot.
func startSilentServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		var accepted []net.Conn
		defer func() {
			for _, conn := range accepted {
				_ = conn.Close()
			}
		}()
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted = append(accepted, conn)
		}
	}()
	return listener.Addr().String()
}

// net.DialTimeout bounds only the TCP connection. A server which completes the connection and
// then remains silent leaves the SSH handshake without any deadline, hanging the apply for as
// long as the peer keeps the socket open.
func TestFetchSingleHostKeyBoundsTheHandshake(t *testing.T) {
	addr := startSilentServer(t)

	done := make(chan error, 1)
	go func() {
		_, err := fetchSingleHostKey(context.Background(), addr, 500*time.Millisecond)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Errorf("fetchSingleHostKey against a silent server returned a nil error; a timeout error MUST be returned")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fetchSingleHostKey never returned; the handshake MUST be bounded by the timeout")
	}
}

func TestFetchSingleHostKeyRejectsEmptyHost(t *testing.T) {
	if line, err := fetchSingleHostKey(context.Background(), "", time.Second); err == nil {
		t.Fatalf("fetchSingleHostKey(\"\") returned (%q, nil); a non-nil error MUST be returned", line)
	}
}

// An IPv6 literal contains colons of its own. A port MUST therefore be detected through
// net.SplitHostPort rather than by searching for a colon.
func TestFetchSingleHostKeyHandlesIPv6Literals(t *testing.T) {
	listener, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	_ = listener.Close()

	signer := newEd25519Signer(t)
	v6Listener, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	t.Cleanup(func() { _ = v6Listener.Close() })
	serveHostKey(t, v6Listener, signer)

	line, err := fetchSingleHostKey(context.Background(), v6Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("fetchSingleHostKey(%q) returned %v; the host key MUST be returned", v6Listener.Addr().String(), err)
	}
	if !strings.Contains(line, signer.PublicKey().Type()) {
		t.Errorf("line contains %q; line MUST record key type %q", line, signer.PublicKey().Type())
	}
}

func TestScanKnownHostsRejectsEmptyHostEntry(t *testing.T) {
	home := t.TempDir()
	addr := startHostKeyServer(t, newEd25519Signer(t))

	if err := ScanKnownHosts(context.Background(), home, "myconfig", false, []string{addr, ""}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger()); err == nil {
		t.Fatalf("ScanKnownHosts with an empty host entry returned a nil error; a non-nil error MUST be returned")
	}
}

// The written file is compared against state. An ordering which follows goroutine completion
// rather than the host list supplied by the caller therefore reports drift on every apply.
func TestScanKnownHostsWritesHostsInInputOrder(t *testing.T) {
	home := t.TempDir()
	var addrs []string
	for i := 0; i < 5; i++ {
		addrs = append(addrs, startHostKeyServer(t, newEd25519Signer(t)))
	}

	if err := ScanKnownHosts(context.Background(), home, "myconfig", false, addrs, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger()); err != nil {
		t.Fatalf("ScanKnownHosts: %v", err)
	}

	data := testutil.ReadFileString(t, filepath.Join(home, ".ssh", "known_hosts_myconfig"))
	previous := -1
	for i, addr := range addrs {
		index := strings.Index(data, bracketedAddress(t, addr))
		if index < 0 {
			t.Fatalf("host %d (%s) absent from the written file", i, addr)
		}
		if index < previous {
			t.Errorf("host %d (%s) appears before its predecessor; input order MUST be preserved", i, addr)
		}
		previous = index
	}
}

func TestScanKnownHostsRecordsEachDistinctHostOnce(t *testing.T) {
	home := t.TempDir()
	addr := startHostKeyServer(t, newEd25519Signer(t))

	if err := ScanKnownHosts(context.Background(), home, "myconfig", false, []string{addr, addr, addr}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger()); err != nil {
		t.Fatalf("ScanKnownHosts: %v", err)
	}

	data := testutil.ReadFileString(t, filepath.Join(home, ".ssh", "known_hosts_myconfig"))
	if count := strings.Count(data, bracketedAddress(t, addr)); count != 1 {
		t.Errorf("host recorded %d times; exactly one entry MUST exist per distinct host", count)
	}
}

// skipIfPort22Reachable guards the two tests below against a sandbox hosting an SSH daemon on
// the loopback default port, which would invalidate the "both dials fail identically"
// assumption on which those tests rely.
func skipIfPort22Reachable(t *testing.T) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:22", 300*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Skip("something is listening on 127.0.0.1:22 in this environment")
	}
}

// An implicit port and an explicit ":22" MUST resolve to the identical dial target, the
// precondition on which the deduplication defect below depends.
func TestFetchSingleHostKeyImplicitAndExplicitDefaultPortDialTheSameAddress(t *testing.T) {
	skipIfPort22Reachable(t)

	_, implicitErr := fetchSingleHostKey(context.Background(), "127.0.0.1", 500*time.Millisecond)
	_, explicitErr := fetchSingleHostKey(context.Background(), "127.0.0.1:22", 500*time.Millisecond)
	if implicitErr == nil || explicitErr == nil {
		t.Fatalf("fetchSingleHostKey against a closed port returned (nil, nil); both the key and the error MUST indicate failure")
	}
	if !strings.Contains(implicitErr.Error(), "127.0.0.1:22") {
		t.Errorf("implicit-port error reads %q; the error MUST name the resolved address 127.0.0.1:22", implicitErr.Error())
	}
	if !strings.Contains(explicitErr.Error(), "127.0.0.1:22") {
		t.Errorf("explicit-port error reads %q; the error MUST name the resolved address 127.0.0.1:22", explicitErr.Error())
	}
}

// "127.0.0.1" and "127.0.0.1:22" name the same real endpoint. Deduplication by exact string
// equality attempts both, reporting two failures, whereas a port-aware comparison would attempt
// the endpoint once and report one.
func TestScanKnownHostsDeduplicatesImplicitAndExplicitDefaultPortForms(t *testing.T) {
	skipIfPort22Reachable(t)
	home := t.TempDir()

	err := ScanKnownHosts(context.Background(), home, "myconfig", false, []string{"127.0.0.1", "127.0.0.1:22"}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
	if err == nil {
		t.Fatalf("ScanKnownHosts against a closed port returned a nil error; a non-nil error MUST be returned")
	}
	if strings.Contains(err.Error(), "2 hosts failed") {
		t.Errorf("error reads %q; \"127.0.0.1\" and \"127.0.0.1:22\" MUST deduplicate to one attempt instead of scanning as two hosts", err.Error())
	}
}

func TestScanKnownHostsCreatesSSHDirectoryWithOwnerOnlyMode(t *testing.T) {
	home := t.TempDir()
	addr := startHostKeyServer(t, newEd25519Signer(t))

	if err := ScanKnownHosts(context.Background(), home, "myconfig", false, []string{addr}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger()); err != nil {
		t.Fatalf("ScanKnownHosts: %v", err)
	}

	testutil.AssertMode(t, filepath.Join(home, ".ssh"), 0o700)
}

// An unbounded goroutine per host exhausts file descriptors on a large catalog. The scan MUST
// complete rather than failing on descriptor limits.
func TestScanKnownHostsHandlesLargeHostLists(t *testing.T) {
	if testing.Short() {
		t.Skip("large host list scan is skipped under -short")
	}
	home := t.TempDir()
	addr := startHostKeyServer(t, newEd25519Signer(t))

	hosts := make([]string, 0, 256)
	for i := 0; i < 256; i++ {
		hosts = append(hosts, addr)
	}

	if err := ScanKnownHosts(context.Background(), home, "myconfig", false, hosts, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger()); err != nil {
		t.Fatalf("ScanKnownHosts with %d entries returned %v; a bounded concurrent scan MUST succeed", len(hosts), err)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh", "known_hosts_myconfig")); err != nil {
		t.Errorf("stat known_hosts: %v", err)
	}
}

func bracketedAddress(t *testing.T, addr string) string {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	return "[" + host + "]:" + port
}
