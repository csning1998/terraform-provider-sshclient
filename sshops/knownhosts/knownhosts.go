// Package knownhosts scans SSH host keys from live, reachable targets and writes the results
// to a known_hosts file, bounded by a caller-supplied wall-clock budget.
package knownhosts

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/fsops"
	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/logging"
)

// maxConcurrentScans bounds the goroutines and sockets ScanKnownHosts opens at once. A large
// host catalog therefore cannot exhaust file descriptors.
const maxConcurrentScans = 32

// ScanKnownHosts queries SSH host keys for given hosts in parallel and writes the results to
// home/.ssh/known_hosts_<configName>. The file is written only when every host succeeds. A
// previously trusted known_hosts file remains untouched on any failure or cancellation.
func ScanKnownHosts(
	ctx context.Context,
	home, configName string,
	poll bool,
	hosts []string,
	budget, dialTimeout, interval time.Duration,
	out logging.Logger,
) error {
	if err := fsops.ValidateHome(home); err != nil {
		return err
	}
	if len(hosts) == 0 {
		return fmt.Errorf("sshops: no hosts provided")
	}
	if err := fsops.ValidateName("config name", configName); err != nil {
		return err
	}
	uniqueHosts := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		if host == "" {
			return fmt.Errorf("sshops: host must not be empty")
		}
		// The dedup key is the resolved dial address from resolveHostAddress.
		// fetchSingleHostKey dials that same address. "10.0.0.1" and "10.0.0.1:22"
		// therefore collapse into one attempt instead of two.
		dialAddr, _ := resolveHostAddress(host)
		if seen[dialAddr] {
			continue
		}
		seen[dialAddr] = true
		uniqueHosts = append(uniqueHosts, host)
	}

	knownHostsFile := filepath.Join(home, ".ssh", "known_hosts_"+configName)
	out.Print(logging.Step, "Preparing SSH known_hosts: "+knownHostsFile)
	out.Print(logging.Task, "Scanning host keys for all nodes...")

	results := make([][]byte, len(uniqueHosts))
	errs := make([]error, len(uniqueHosts))
	sem := make(chan struct{}, maxConcurrentScans)
	var wg sync.WaitGroup
scanLoop:
	for i, host := range uniqueHosts {
		select {
		case <-ctx.Done():
			break scanLoop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i], errs[i] = ScanHostKey(ctx, host, poll, budget, dialTimeout, interval, out)
		}(i, host)
	}
	wg.Wait()

	// A cancellation observed during scanning MUST be reported through errors.Is instead of
	// folding into the generic per-host failure count below. A caller distinguishes an
	// interrupted apply from a genuine connectivity failure through errors.Is.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("sshops: scan cancelled: %w", err)
	}

	var combined bytes.Buffer
	failed := 0
	for i, host := range uniqueHosts {
		if errs[i] != nil {
			out.Print(logging.Error, "Timed out or failed scanning "+host)
			failed++
			continue
		}
		combined.Write(results[i])
	}
	if failed > 0 {
		return fmt.Errorf("sshops: %d hosts failed to initialize SSH", failed)
	}

	if err := fsops.AtomicWriteFile(home, knownHostsFile, combined.Bytes(), 0o600); err != nil {
		return fmt.Errorf("sshops: write %s: %w", knownHostsFile, err)
	}

	out.Print(logging.OK, "Host key scanning complete.")
	out.PrintDivider("")
	return nil
}

// errHostKeyCaptured aborts the handshake once HostKeyCallback records the server key.
// Scanning requires only the key, not a full authenticated session.
var errHostKeyCaptured = errors.New("sshops: host key captured")

// resolveHostAddress splits an optional port from host. An absent port defaults to 22.
// resolveHostAddress returns the dial address and the known_hosts address form: bracketed
// "[host]:port" for an explicit port, or plain host for the default port.
func resolveHostAddress(host string) (dialAddr, knownHostsAddr string) {
	hostPart, port, splitErr := net.SplitHostPort(host)
	explicitPort := splitErr == nil
	if !explicitPort {
		hostPart, port = host, "22"
	}
	dialAddr = net.JoinHostPort(hostPart, port)

	knownHostsAddr = hostPart
	if explicitPort {
		knownHostsAddr = "[" + hostPart + "]:" + port
	}
	return dialAddr, knownHostsAddr
}

// fetchSingleHostKey opens a raw SSH handshake. The handshake accepts every host key
// algorithm which the server offers. fetchSingleHostKey returns the corresponding known_hosts
// line with the hostname unhashed.
func fetchSingleHostKey(ctx context.Context, host string, timeout time.Duration) (string, error) {
	if host == "" {
		return "", fmt.Errorf("sshops: host must not be empty")
	}
	addr, knownHostsAddr := resolveHostAddress(host)

	var captured ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:    "entry-known-hosts-scan",
		Auth:    []ssh.AuthMethod{ssh.Password("")},
		Timeout: timeout,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			captured = key
			return errHostKeyCaptured
		},
	}

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("sshops: dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", fmt.Errorf("sshops: set deadline for %s: %w", addr, err)
	}

	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if !acceptCapturedHostKey(captured, err) {
		return "", fmt.Errorf("sshops: no host key captured from %s: %w", addr, err)
	}
	return formatKnownHostsLine([]string{knownHostsAddr}, captured), nil
}

// acceptCapturedHostKey reports whether a captured host key MUST be trusted. A handshake error
// which does not unwrap to errHostKeyCaptured MUST NOT be treated as a successful capture.
// The rule applies regardless of whether the callback already recorded a key.
func acceptCapturedHostKey(captured ssh.PublicKey, err error) bool {
	return captured != nil && errors.Is(err, errHostKeyCaptured)
}

func formatKnownHostsLine(addresses []string, key ssh.PublicKey) string {
	return strings.Join(addresses, ",") + " " + key.Type() + " " +
		base64.StdEncoding.EncodeToString(key.Marshal()) + "\n"
}

// ScanHostKey attempts host once when poll is false, or retries within the wall-clock bound of
// budget when poll is true. ScanHostKey stops early when ctx is cancelled. Each dial attempt
// clamps to whatever remains of budget.
func ScanHostKey(
	ctx context.Context,
	host string,
	poll bool,
	budget, dialTimeout, interval time.Duration,
	out logging.Logger,
) ([]byte, error) {
	if !poll {
		line, err := fetchSingleHostKey(ctx, host, 5*time.Second)
		if err != nil {
			out.Print(logging.Warn, "Failed to scan "+host)
			return nil, err
		}
		out.Print(logging.OK, "Scanned "+host)
		return []byte(line), nil
	}

	out.Print(logging.Task, "Waiting for SSH on "+host+" ...")
	deadline := time.Now().Add(budget)
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("sshops: poll %s: %w", host, err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("sshops: timed out waiting for %s", host)
		}
		attemptTimeout := dialTimeout
		if remaining < attemptTimeout {
			attemptTimeout = remaining
		}
		if line, err := fetchSingleHostKey(ctx, host, attemptTimeout); err == nil {
			out.Print(logging.OK, host+" is ready.")
			return []byte(line), nil
		}

		remaining = time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("sshops: timed out waiting for %s", host)
		}
		wait := interval
		if remaining < wait {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("sshops: poll %s: %w", host, ctx.Err())
		case <-timer.C:
		}
	}
}
