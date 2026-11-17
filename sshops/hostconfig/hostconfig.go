// Package hostconfig renders and parses one ssh_config Host block file per cluster. Each
// file covers the identity file, known_hosts file, and connection policy every node in the
// file shares.
package hostconfig

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/fsops"
)

// formatBoolean renders a bool as the legacy ssh_config "yes"/"no" token.
func formatBoolean(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// Node is one Host block within a file written by Write.
type Node struct {
	Alias    string
	Hostname string
	User     string
}

// Spec contains the policy shared by every node in one Write call.
type Spec struct {
	Nodes                  []Node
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

// Parse extracts the fields which Render writes back out of ssh_config content. A directive
// which Render never writes is ignored, as is any content preceding the first Host line.
func Parse(content string) Spec {
	var spec Spec
	var current *Node
	for _, line := range strings.Split(content, "\n") {
		if m := hostConfigBlockRe.FindStringSubmatch(line); m != nil {
			spec.Nodes = append(spec.Nodes, Node{Alias: m[1]})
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

// Render produces the ssh_config content for spec without touching the filesystem. A caller
// compares an on-disk file against that content to check whether the current state matches
// the spec. Every field is validated first because ssh_config does not define newline quoting.
func Render(spec Spec) (string, error) {
	if len(spec.Nodes) == 0 {
		return "", fmt.Errorf("sshops: host config must declare at least one node")
	}
	if err := validateValue("identity_file", spec.IdentityFile); err != nil {
		return "", err
	}
	if err := validateValue("known_hosts_file", spec.KnownHostsFile); err != nil {
		return "", err
	}

	seenAliases := make(map[string]bool, len(spec.Nodes))
	for _, node := range spec.Nodes {
		if err := validateValue("node alias", node.Alias); err != nil {
			return "", err
		}
		if err := validateValue("node hostname", node.Hostname); err != nil {
			return "", err
		}
		if err := validateValue("node user", node.User); err != nil {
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

// validateValue ensures Host fields are non-empty and free of line breaks.
// fsops.ValidateNoLineBreak checks for the line break. Empty values are forbidden since
// every field rendered into a Host block is required.
func validateValue(kind, value string) error {
	if value == "" {
		return fmt.Errorf("sshops: %s must not be empty", kind)
	}
	return fsops.ValidateNoLineBreak(kind, value)
}

// Write renders one Host block per spec.Nodes entry to home/.ssh/ssh_<configName>, the naming
// convention on which the ssh_* glob inside the verify package depends.
func Write(home, configName string, spec Spec) (configPath string, err error) {
	if err := fsops.ValidateHome(home); err != nil {
		return "", err
	}
	if err := fsops.ValidateName("config name", configName); err != nil {
		return "", err
	}

	rendered, err := Render(spec)
	if err != nil {
		return "", err
	}

	configPath = filepath.Join(home, ".ssh", "ssh_"+configName)
	if err := fsops.AtomicWriteFile(home, configPath, []byte(rendered), 0o600); err != nil {
		return "", err
	}
	return configPath, nil
}
