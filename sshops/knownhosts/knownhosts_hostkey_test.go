package knownhosts

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

// startHostKeyServer accepts handshakes on an ephemeral port and presents signer as its host
// key. The handshake fails at authentication, which is past the point where a scanning client
// has already received the host key.
func startHostKeyServer(t *testing.T, signer ssh.Signer) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	serveHostKey(t, listener, signer)
	return listener.Addr().String()
}

// serveHostKey drives the accept loop for a listener which the caller owns, which lets a test
// bind a specific address family before attaching the handshake behaviour.
func serveHostKey(t *testing.T, listener net.Listener, signer ssh.Signer) {
	t.Helper()
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(signer)

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _, _, _ = ssh.NewServerConn(conn, cfg)
			}()
		}
	}()
}

func newEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return newSignerFromKey(t, priv)
}

func newRSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return newSignerFromKey(t, priv)
}

func newECDSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	return newSignerFromKey(t, priv)
}

func newSignerFromKey(t *testing.T, key any) ssh.Signer {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer
}

func TestFetchSingleHostKeyHonoursExplicitPort(t *testing.T) {
	signer := newEd25519Signer(t)
	addr := startHostKeyServer(t, signer)

	line, err := fetchSingleHostKey(context.Background(), addr, 5*time.Second)
	if err != nil {
		t.Fatalf("fetchSingleHostKey(%q) returned %v; the host key of the listening server MUST be returned", addr, err)
	}

	_, _, parsedKey, _, _, parseErr := ssh.ParseKnownHosts([]byte(line))
	if parseErr != nil {
		t.Fatalf("ParseKnownHosts(%q): %v", line, parseErr)
	}
	if string(parsedKey.Marshal()) != string(signer.PublicKey().Marshal()) {
		t.Errorf("scanned key does not match the host key of the server")
	}
}

// A known_hosts entry for a non-default port MUST use the OpenSSH "[host]:port" address form,
// which is the only form ssh matches against when connecting to the port.
func TestFetchSingleHostKeyBracketsNonDefaultPort(t *testing.T) {
	addr := startHostKeyServer(t, newEd25519Signer(t))
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}

	line, err := fetchSingleHostKey(context.Background(), addr, 5*time.Second)
	if err != nil {
		t.Fatalf("fetchSingleHostKey(%q): %v", addr, err)
	}

	want := "[" + host + "]:" + port
	if got := strings.Fields(line)[0]; got != want {
		t.Errorf("address field contains %q; field MUST equal %q", got, want)
	}
}

func TestFetchSingleHostKeyAcceptsRSAOnlyServer(t *testing.T) {
	signer := newRSASigner(t)
	addr := startHostKeyServer(t, signer)

	line, err := fetchSingleHostKey(context.Background(), addr, 5*time.Second)
	if err != nil {
		t.Fatalf("fetchSingleHostKey against an RSA-only server returned %v; the host key of the server MUST be returned", err)
	}
	if !strings.Contains(line, signer.PublicKey().Type()) {
		t.Errorf("line contains %q; line MUST record key type %q", line, signer.PublicKey().Type())
	}
}

func TestFetchSingleHostKeyAcceptsECDSAOnlyServer(t *testing.T) {
	signer := newECDSASigner(t)
	addr := startHostKeyServer(t, signer)

	line, err := fetchSingleHostKey(context.Background(), addr, 5*time.Second)
	if err != nil {
		t.Fatalf("fetchSingleHostKey against an ECDSA-only server returned %v; the host key of the server MUST be returned", err)
	}
	if !strings.Contains(line, signer.PublicKey().Type()) {
		t.Errorf("line contains %q; line MUST record key type %q", line, signer.PublicKey().Type())
	}
}

func TestScanKnownHostsWritesOwnerOnlyMode(t *testing.T) {
	home := t.TempDir()
	addr := startHostKeyServer(t, newEd25519Signer(t))

	err := ScanKnownHosts(context.Background(), home, "myconfig", false, []string{addr}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger())
	if err != nil {
		t.Fatalf("ScanKnownHosts: %v", err)
	}

	testutil.AssertMode(t, filepath.Join(home, ".ssh", "known_hosts_myconfig"), 0o600)
}

// An abrupt close before any key exchange MUST NOT yield a line. The HostKeyCallback is never
// invoked. captured remains nil. fetchSingleHostKey MUST NOT confuse this close with a
// successfully captured key.
func TestFetchSingleHostKeyYieldsNoLineWhenConnectionClosesBeforeKeyExchange(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		_ = conn.Close()
	}()

	line, err := fetchSingleHostKey(context.Background(), listener.Addr().String(), 5*time.Second)
	if err == nil {
		t.Fatalf("fetchSingleHostKey against a connection closed before key exchange returned (%q, nil); a non-nil error MUST be returned", line)
	}
	if line != "" {
		t.Errorf("fetchSingleHostKey returned non-empty line on failure: %q", line)
	}
}

func TestScanKnownHostsWriteLeavesNoTemporaryFiles(t *testing.T) {
	home := t.TempDir()
	addr := startHostKeyServer(t, newEd25519Signer(t))

	if err := ScanKnownHosts(context.Background(), home, "myconfig", false, []string{addr}, testBudget, testDialTimeout, testInterval, testutil.DiscardLogger()); err != nil {
		t.Fatalf("ScanKnownHosts: %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(home, ".ssh"))
	if err != nil {
		t.Fatalf("read .ssh: %v", err)
	}
	for _, entry := range entries {
		if entry.Name() != "known_hosts_myconfig" {
			t.Errorf(".ssh directory contains %q; only the known_hosts file MUST remain, with no temporary files retained", entry.Name())
		}
	}
}
