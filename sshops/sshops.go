// Package sshops provides SSH key generation, connectivity verification, and configuration helpers.
package sshops

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// PollBudget bounds the wall-clock time scanMultipleHostKeys spends retrying one host.
// PollDialTimeout bounds each dial attempt and PollInterval separates attempts. All three are
// variables a test can shrink instead of constants.
var (
	PollBudget      = 150 * time.Second
	PollDialTimeout = 2 * time.Second
	PollInterval    = 1 * time.Second
)

// KeyExists reports whether a private key file exists at the specified path.
func KeyExists(privateKeyPath string) bool {
	if privateKeyPath == "" {
		return false
	}
	_, err := os.Stat(privateKeyPath)
	return err == nil
}

// GenerateKey creates a new keypair of the given algorithm ("ed25519" or "rsa", defaulting
// to "ed25519" when empty) at home/.ssh/<keyName>. A failure writing the public half also
// removes the private half, because no private key can recover its own public half.
func GenerateKey(home, keyName, algorithm string, overwrite bool, out Logger) (privateKeyPath string, err error) {
	if err := validateHome(home); err != nil {
		return "", err
	}
	if err := validateName("key name", keyName); err != nil {
		return "", err
	}

	privateKeyPath = filepath.Join(home, ".ssh", keyName)
	publicKeyPath := privateKeyPath + ".pub"

	unlock := lockForPath(privateKeyPath)
	defer unlock()

	if _, statErr := os.Stat(privateKeyPath); statErr == nil && !overwrite {
		return "", fmt.Errorf("sshops: %s already exists; pass overwrite to replace it", privateKeyPath)
	}

	out.Print(Task, "Generating "+algorithm+" key at '"+privateKeyPath+"'...")

	pub, priv, err := generateKeyPair(algorithm)
	if err != nil {
		return "", err
	}

	block, err := ssh.MarshalPrivateKey(priv, keyName)
	if err != nil {
		return "", fmt.Errorf("sshops: marshal OpenSSH private key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("sshops: derive public key: %w", err)
	}
	authorizedKeyLine := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(sshPub)), "\n") + " " + keyName + "\n"

	if err := atomicWriteFile(home, privateKeyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", fmt.Errorf("sshops: write %s: %w", privateKeyPath, err)
	}
	if err := atomicWriteFile(home, publicKeyPath, []byte(authorizedKeyLine), 0o644); err != nil {
		_ = os.Remove(privateKeyPath)
		return "", fmt.Errorf("sshops: write %s: %w", publicKeyPath, err)
	}

	out.Print(OK, "Key generated successfully.")
	return privateKeyPath, nil
}

// IdentityKeyAlgorithm inspects the OpenSSH public key at home/.ssh/<name>.pub and returns the
// encoded algorithm, letting ImportState recover the algorithm attribute from the key material
// rather than from a practitioner-supplied guess capable of triggering RequiresReplace.
func IdentityKeyAlgorithm(home, name string) (algorithm, privateKeyPath, publicKeyPath string, err error) {
	if err := validateHome(home); err != nil {
		return "", "", "", err
	}
	if err := validateName("key name", name); err != nil {
		return "", "", "", err
	}

	privateKeyPath = filepath.Join(home, ".ssh", name)
	publicKeyPath = privateKeyPath + ".pub"

	if _, err := os.Stat(privateKeyPath); err != nil {
		return "", "", "", fmt.Errorf("sshops: stat %s: %w", privateKeyPath, err)
	}
	pubData, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return "", "", "", fmt.Errorf("sshops: read %s: %w", publicKeyPath, err)
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil {
		return "", "", "", fmt.Errorf("sshops: parse %s: %w", publicKeyPath, err)
	}

	switch pubKey.Type() {
	case "ssh-ed25519":
		algorithm = "ed25519"
	case "ssh-rsa":
		algorithm = "rsa"
	default:
		return "", "", "", fmt.Errorf("sshops: public key at %s has unsupported type %q", publicKeyPath, pubKey.Type())
	}
	return algorithm, privateKeyPath, publicKeyPath, nil
}

// generateKeyPair dispatches to the key generator for the requested algorithm. An empty algorithm
// string is treated as "ed25519".
func generateKeyPair(algorithm string) (crypto.PublicKey, crypto.PrivateKey, error) {
	switch algorithm {
	case "", "ed25519":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("sshops: generate ed25519 key: %w", err)
		}
		return pub, priv, nil
	case "rsa":
		priv, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, nil, fmt.Errorf("sshops: generate rsa key: %w", err)
		}
		return priv.Public(), priv, nil
	default:
		return nil, nil, fmt.Errorf("sshops: algorithm %q must be \"ed25519\" or \"rsa\"", algorithm)
	}
}

var hostLineRe = regexp.MustCompile(`^Host\s+(\S+)`)
var knownHostsLineRe = regexp.MustCompile(`UserKnownHostsFile\s+(\S+)`)

// VerifyConnectivity performs strict public-key SSH connection tests against hosts in home/.ssh/ssh_*.
func VerifyConnectivity(home string, out Logger) error {
	sshDir := filepath.Join(home, ".ssh")
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return fmt.Errorf("sshops: read %s: %w", sshDir, err)
	}

	var configFiles []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "ssh_") {
			configFiles = append(configFiles, filepath.Join(sshDir, e.Name()))
		}
	}
	if len(configFiles) == 0 {
		return fmt.Errorf("sshops: no IaC SSH config files found matching %s/ssh_*", sshDir)
	}

	allPassed := true
	for _, configFile := range configFiles {
		out.PrintDivider("")
		out.Print(Info, "Verifying configuration: "+filepath.Base(configFile))

		data, err := os.ReadFile(configFile)
		if err != nil {
			return fmt.Errorf("sshops: read %s: %w", configFile, err)
		}

		knownHostsFile := ""
		var hosts []string
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			line := scanner.Text()
			if m := knownHostsLineRe.FindStringSubmatch(line); m != nil && knownHostsFile == "" {
				knownHostsFile = expandTildePath(home, m[1])
			}
			if m := hostLineRe.FindStringSubmatch(line); m != nil {
				hosts = append(hosts, m[1])
			}
		}
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("sshops: scan %s: %w", configFile, err)
		}

		if knownHostsFile == "" {
			out.Print(Error, "No UserKnownHostsFile directive found in "+configFile)
			allPassed = false
			continue
		}
		if _, err := os.Stat(knownHostsFile); err != nil {
			out.Print(Error, "Known hosts file not found at "+knownHostsFile)
			out.Print(Info, "Please ensure the corresponding Terraform layer has been applied successfully.")
			allPassed = false
			continue
		}
		if len(hosts) == 0 {
			out.Print(Warn, "No hosts found in "+configFile)
			continue
		}

		for _, host := range hosts {
			out.Print(Task, "Verifying connection to host: "+host+"...")
			cmd := exec.Command("ssh", "-n",
				"-F", configFile,
				"-o", "ConnectTimeout=5",
				"-o", "BatchMode=yes",
				"-o", "PasswordAuthentication=no",
				"-o", "StrictHostKeyChecking=yes",
				"-o", "UserKnownHostsFile="+knownHostsFile,
				host, "true")
			if err := cmd.Run(); err != nil {
				out.Print(Error, "Could not connect to "+host+" using strict key-based authentication.")
				allPassed = false
				continue
			}
			out.Print(OK, "Connected to "+host+" via public key.")
		}
	}

	out.PrintDivider("")
	if !allPassed {
		return fmt.Errorf("sshops: one or more SSH verification checks failed")
	}
	out.Print(OK, "All SSH verifications completed successfully.")
	return nil
}

func expandTildePath(home, path string) string {
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return path
}

// AddSSHIncludeDirective prepends the Include directive to home/.ssh/config if not already present.
func AddSSHIncludeDirective(home, includePath string) error {
	if err := validateHome(home); err != nil {
		return err
	}
	if includePath == "" {
		return fmt.Errorf("sshops: no config path provided")
	}
	if err := validateNoLineBreak("include path", includePath); err != nil {
		return err
	}

	return withConfigLock(home, func() error {
		configFile := filepath.Join(home, ".ssh", "config")
		includeLine := "Include " + includePath

		existing, err := os.ReadFile(configFile)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("sshops: read %s: %w", configFile, err)
		}

		if hasIncludeLine(string(existing), includeLine) {
			return nil
		}

		newContent := includeLine + "\n" + string(existing)
		if err := atomicWriteFile(home, configFile, []byte(newContent), 0o600); err != nil {
			return err
		}
		return nil
	})
}

// RemoveSSHIncludeDirective deletes matching Include directives from home/.ssh/config, leaving
// a file with no matching line untouched and retaining an emptied file rather than deleting
// a file which tooling outside this package may have created.
func RemoveSSHIncludeDirective(home, includePath string) error {
	if err := validateHome(home); err != nil {
		return err
	}
	if includePath == "" {
		return fmt.Errorf("sshops: no config path provided")
	}
	if err := validateNoLineBreak("include path", includePath); err != nil {
		return err
	}

	return withConfigLock(home, func() error {
		configFile := filepath.Join(home, ".ssh", "config")
		includeLine := "Include " + includePath

		data, err := os.ReadFile(configFile)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("sshops: read %s: %w", configFile, err)
		}

		// Each kept chunk carries its own original terminator verbatim (see
		// splitConfigLines). The original terminator of a removed line disappears along
		// with the line, leaving no dangling separator on whichever line now ends the file.
		var kept []string
		removed := false
		for _, chunk := range splitConfigLines(string(data)) {
			line := strings.TrimSuffix(strings.TrimSuffix(chunk, "\n"), "\r")
			if line == includeLine {
				removed = true
				continue
			}
			kept = append(kept, chunk)
		}
		if !removed {
			return nil
		}

		content := strings.Join(kept, "")
		if err := atomicWriteFile(home, configFile, []byte(content), 0o600); err != nil {
			return err
		}
		return nil
	})
}

// HasSSHIncludeDirective reports whether home/.ssh/config already carries the exact
// "Include <includePath>" line. A missing config file reports false instead of an error.
func HasSSHIncludeDirective(home, includePath string) (bool, error) {
	configFile := filepath.Join(home, ".ssh", "config")
	data, err := os.ReadFile(configFile)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("sshops: read %s: %w", configFile, err)
	}
	return hasIncludeLine(string(data), "Include "+includePath), nil
}

func hasIncludeLine(content, includeLine string) bool {
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSuffix(line, "\r") == includeLine {
			return true
		}
	}
	return false
}

// maxConcurrentScans bounds the goroutines and sockets ScanKnownHosts opens at once. A large
// host catalog therefore cannot exhaust file descriptors.
const maxConcurrentScans = 32

// ScanKnownHosts queries SSH host keys for given hosts in parallel and writes the results to
// home/.ssh/known_hosts_<configName>. The file is written only when every host succeeds,
// leaving a previously trusted known_hosts file untouched on any failure or cancellation.
func ScanKnownHosts(ctx context.Context, home, configName string, poll bool, hosts []string, out Logger) error {
	if err := validateHome(home); err != nil {
		return err
	}
	if len(hosts) == 0 {
		return fmt.Errorf("sshops: no hosts provided")
	}
	if err := validateName("config name", configName); err != nil {
		return err
	}
	uniqueHosts := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		if host == "" {
			return fmt.Errorf("sshops: host must not be empty")
		}
		// The dedup key is the resolved dial address, the same normalization
		// fetchSingleHostKey applies. "10.0.0.1" and "10.0.0.1:22" therefore collapse to
		// one attempt instead of being scanned and recorded as two distinct hosts.
		dialAddr, _ := resolveHostAddress(host)
		if seen[dialAddr] {
			continue
		}
		seen[dialAddr] = true
		uniqueHosts = append(uniqueHosts, host)
	}

	knownHostsFile := filepath.Join(home, ".ssh", "known_hosts_"+configName)
	out.Print(Step, "Preparing SSH known_hosts: "+knownHostsFile)
	out.Print(Task, "Scanning host keys for all nodes...")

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
			results[i], errs[i] = scanMultipleHostKeys(ctx, host, poll, out)
		}(i, host)
	}
	wg.Wait()

	// A cancellation observed during scanning MUST be reported through errors.Is instead of
	// folding into the generic per-host failure count below, letting a caller distinguish an
	// interrupted apply from a genuine connectivity failure.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("sshops: scan cancelled: %w", err)
	}

	var combined bytes.Buffer
	failed := 0
	for i, host := range uniqueHosts {
		if errs[i] != nil {
			out.Print(Error, "Timed out or failed scanning "+host)
			failed++
			continue
		}
		combined.Write(results[i])
	}
	if failed > 0 {
		return fmt.Errorf("sshops: %d hosts failed to initialize SSH", failed)
	}

	if err := atomicWriteFile(home, knownHostsFile, combined.Bytes(), 0o600); err != nil {
		return fmt.Errorf("sshops: write %s: %w", knownHostsFile, err)
	}

	out.Print(OK, "Host key scanning complete.")
	out.PrintDivider("")
	return nil
}

// errHostKeyCaptured aborts the handshake once HostKeyCallback records the server key.
// Scanning requires only the key, not a full authenticated session.
var errHostKeyCaptured = errors.New("sshops: host key captured")

// resolveHostAddress splits an optional port from host, defaulting to 22 when absent, and
// returns the dial address alongside the known_hosts address form: the bracketed
// "[host]:port" form OpenSSH uses for an explicit port, or the plain host for the default port.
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

// fetchSingleHostKey opens a raw SSH handshake accepting whichever host key algorithm the
// server offers, returning the corresponding known_hosts line with the hostname unhashed.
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
// which does not unwrap to errHostKeyCaptured MUST NOT be treated as a successful capture,
// regardless of whether the callback already recorded a key.
func acceptCapturedHostKey(captured ssh.PublicKey, err error) bool {
	return captured != nil && errors.Is(err, errHostKeyCaptured)
}

func formatKnownHostsLine(addresses []string, key ssh.PublicKey) string {
	return strings.Join(addresses, ",") + " " + key.Type() + " " +
		base64.StdEncoding.EncodeToString(key.Marshal()) + "\n"
}

// scanMultipleHostKeys attempts host once when poll is false, or retries within the wall-clock
// bound of PollBudget when poll is true, stopping early when ctx is cancelled. Each dial
// attempt clamps to whatever remains of the budget, keeping the bound exact rather than approximate.
func scanMultipleHostKeys(ctx context.Context, host string, poll bool, out Logger) ([]byte, error) {
	if !poll {
		line, err := fetchSingleHostKey(ctx, host, 5*time.Second)
		if err != nil {
			out.Print(Warn, "Failed to scan "+host)
			return nil, err
		}
		out.Print(OK, "Scanned "+host)
		return []byte(line), nil
	}

	out.Print(Task, "Waiting for SSH on "+host+" ...")
	deadline := time.Now().Add(PollBudget)
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("sshops: poll %s: %w", host, err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("sshops: timed out waiting for %s", host)
		}
		dialTimeout := PollDialTimeout
		if remaining < dialTimeout {
			dialTimeout = remaining
		}
		if line, err := fetchSingleHostKey(ctx, host, dialTimeout); err == nil {
			out.Print(OK, host+" is ready.")
			return []byte(line), nil
		}

		remaining = time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("sshops: timed out waiting for %s", host)
		}
		wait := PollInterval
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

// formatBoolean renders a bool as the legacy ssh_config "yes"/"no" token.
func formatBoolean(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// HostConfigNode is one Host block within a file written by WriteHostConfig.
type HostConfigNode struct {
	Alias    string
	Hostname string
	User     string
}

// HostConfigSpec holds the policy shared by every node in one WriteHostConfig call.
type HostConfigSpec struct {
	Nodes                  []HostConfigNode
	IdentityFile           string
	KnownHostsFile         string
	StrictHostKeyChecking  bool
	PasswordAuthentication bool
}

var (
	hostConfigBlockRe          = regexp.MustCompile(`^Host\s+(\S+)`)
	hostConfigHostNameRe       = regexp.MustCompile(`^\s*HostName\s+(\S+)`)
	hostConfigUserRe           = regexp.MustCompile(`^\s*User\s+(\S+)`)
	hostConfigIdentityFileRe   = regexp.MustCompile(`^\s*IdentityFile\s+(\S+)`)
	hostConfigKnownHostsRe     = regexp.MustCompile(`^\s*UserKnownHostsFile\s+(\S+)`)
	hostConfigStrictCheckingRe = regexp.MustCompile(`^\s*StrictHostKeyChecking\s+(\S+)`)
	hostConfigPasswordAuthRe   = regexp.MustCompile(`^\s*PasswordAuthentication\s+(\S+)`)
)

// ParseHostConfig extracts the fields which RenderHostConfig writes back out of ssh_config
// content. A directive which RenderHostConfig never writes is ignored, as is any content
// preceding the first Host line.
func ParseHostConfig(content string) HostConfigSpec {
	var spec HostConfigSpec
	var current *HostConfigNode
	for _, line := range strings.Split(content, "\n") {
		if m := hostConfigBlockRe.FindStringSubmatch(line); m != nil {
			spec.Nodes = append(spec.Nodes, HostConfigNode{Alias: m[1]})
			current = &spec.Nodes[len(spec.Nodes)-1]
			continue
		}
		if current == nil {
			continue
		}
		switch {
		case hostConfigHostNameRe.MatchString(line):
			current.Hostname = hostConfigHostNameRe.FindStringSubmatch(line)[1]
		case hostConfigUserRe.MatchString(line):
			current.User = hostConfigUserRe.FindStringSubmatch(line)[1]
		case hostConfigIdentityFileRe.MatchString(line):
			spec.IdentityFile = hostConfigIdentityFileRe.FindStringSubmatch(line)[1]
		case hostConfigKnownHostsRe.MatchString(line):
			spec.KnownHostsFile = hostConfigKnownHostsRe.FindStringSubmatch(line)[1]
		case hostConfigStrictCheckingRe.MatchString(line):
			spec.StrictHostKeyChecking = hostConfigStrictCheckingRe.FindStringSubmatch(line)[1] == "yes"
		case hostConfigPasswordAuthRe.MatchString(line):
			spec.PasswordAuthentication = hostConfigPasswordAuthRe.FindStringSubmatch(line)[1] == "yes"
		}
	}
	return spec
}

// RenderHostConfig produces the ssh_config content for spec without touching the filesystem,
// letting a caller compare an on-disk file against the content which the current state expects.
// Every field is validated first because ssh_config does not define newline quoting.
func RenderHostConfig(spec HostConfigSpec) (string, error) {
	if len(spec.Nodes) == 0 {
		return "", fmt.Errorf("sshops: host config must declare at least one node")
	}
	if err := validateHostConfigValue("identity_file", spec.IdentityFile); err != nil {
		return "", err
	}
	if err := validateHostConfigValue("known_hosts_file", spec.KnownHostsFile); err != nil {
		return "", err
	}

	seenAliases := make(map[string]bool, len(spec.Nodes))
	for _, node := range spec.Nodes {
		if err := validateHostConfigValue("node alias", node.Alias); err != nil {
			return "", err
		}
		if err := validateHostConfigValue("node hostname", node.Hostname); err != nil {
			return "", err
		}
		if err := validateHostConfigValue("node user", node.User); err != nil {
			return "", err
		}
		if seenAliases[node.Alias] {
			return "", fmt.Errorf("sshops: duplicate node alias %q", node.Alias)
		}
		seenAliases[node.Alias] = true
	}

	strictChecking := formatBoolean(spec.StrictHostKeyChecking)
	passwordAuth := formatBoolean(spec.PasswordAuthentication)

	var content strings.Builder
	for _, node := range spec.Nodes {
		fmt.Fprintf(&content, "Host %s\n  HostName %s\n  User %s\n  IdentityFile %s\n  UserKnownHostsFile %s\n  StrictHostKeyChecking %s\n  PasswordAuthentication %s\n\n",
			node.Alias, node.Hostname, node.User, spec.IdentityFile, spec.KnownHostsFile, strictChecking, passwordAuth)
	}
	return content.String(), nil
}

// validateHostConfigValue ensures Host fields are non-empty and free of line breaks.
// Line breaks are checked by validateNoLineBreak while empty values are forbidden
// because all fields rendered into a Host block are required.
func validateHostConfigValue(kind, value string) error {
	if value == "" {
		return fmt.Errorf("sshops: %s must not be empty", kind)
	}
	return validateNoLineBreak(kind, value)
}

// WriteHostConfig renders one Host block per spec.Nodes entry to home/.ssh/ssh_<configName>,
// the naming convention on which the ssh_* glob inside VerifyConnectivity depends.
func WriteHostConfig(home, configName string, spec HostConfigSpec) (configPath string, err error) {
	if err := validateHome(home); err != nil {
		return "", err
	}
	if err := validateName("config name", configName); err != nil {
		return "", err
	}

	rendered, err := RenderHostConfig(spec)
	if err != nil {
		return "", err
	}

	configPath = filepath.Join(home, ".ssh", "ssh_"+configName)
	if err := atomicWriteFile(home, configPath, []byte(rendered), 0o600); err != nil {
		return "", err
	}
	return configPath, nil
}
