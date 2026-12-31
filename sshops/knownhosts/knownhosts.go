// Package knownhosts scans SSH host keys from reachable targets and writes known_hosts files within a wall clock budget.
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

// maxConcurrentScans limits concurrent goroutines and sockets to avoid exhausting file descriptors on large host catalogs.
const maxConcurrentScans = 32

// ScanKnownHosts leaves an existing known_hosts file untouched unless every host scan succeeds.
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
		// Deduplicating by resolved dial address collapses implicit port 22 and explicit :22 entries into one attempt.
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

	// Wrapping ctx.Err allows callers to distinguish cancellation from connectivity failures via errors.Is.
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

// errHostKeyCaptured aborts the SSH handshake after HostKeyCallback records the key because scanning skips authentication.
var errHostKeyCaptured = errors.New("sshops: host key captured")

// resolveHostAddress defaults missing ports to 22 and brackets explicit ports to match OpenSSH known_hosts syntax.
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

// acceptCapturedHostKey rejects captured keys when the handshake fails for reasons unrelated to errHostKeyCaptured.
func acceptCapturedHostKey(captured ssh.PublicKey, err error) bool {
	return captured != nil && errors.Is(err, errHostKeyCaptured)
}

func formatKnownHostsLine(addresses []string, key ssh.PublicKey) string {
	return strings.Join(addresses, ",") + " " + key.Type() + " " +
		base64.StdEncoding.EncodeToString(key.Marshal()) + "\n"
}

// ScanHostKey clamps each dial timeout and retry wait to the remaining budget when poll is true.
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
