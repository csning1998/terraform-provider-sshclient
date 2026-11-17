// Package sshops provides SSH key generation, connectivity verification, and configuration
// helpers. Every exported symbol here delegates to one of the concern subpackages under
// sshops (keygen, knownhosts, include, hostconfig, verify). The external API remains stable.
package sshops

import (
	"context"
	"time"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/hostconfig"
	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/include"
	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/logging"
	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/keygen"
	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/knownhosts"
	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/verify"
)

// Level enumerates the output severities the operations of sshops report through Logger.
type Level = logging.Level

const (
	Info  = logging.Info
	Step  = logging.Step
	Task  = logging.Task
	Warn  = logging.Warn
	Error = logging.Error
	OK    = logging.OK
)

// Logger receives progress and outcome messages from the operations of sshops. A caller
// determines how a message is presented because sshops does not impose a policy on color,
// destination stream, or structured capture.
type Logger = logging.Logger

// StreamLogger routes Error-level messages to ErrOut and every other level to Out.
type StreamLogger = logging.StreamLogger

// HostConfigNode is one Host block within a file written by WriteHostConfig.
type HostConfigNode = hostconfig.Node

// HostConfigSpec contains the policy shared by every node in one WriteHostConfig call.
type HostConfigSpec = hostconfig.Spec

// KeyExists reports whether a private key file exists at the specified path.
var KeyExists = keygen.KeyExists

// GenerateKey creates a new keypair of the given algorithm ("ed25519" or "rsa", defaulting
// to "ed25519" when empty) at home/.ssh/<keyName>.
var GenerateKey = keygen.GenerateKey

// IdentityKeyAlgorithm inspects the OpenSSH public key at home/.ssh/<name>.pub and returns the
// encoded algorithm. ImportState uses the returned algorithm to recover the algorithm attribute
// from the key material, because a practitioner-supplied guess could trigger RequiresReplace.
var IdentityKeyAlgorithm = keygen.IdentityKeyAlgorithm

// VerifyConnectivity performs strict public-key SSH connection tests against hosts in home/.ssh/ssh_*.
var VerifyConnectivity = verify.VerifyConnectivity

// AddSSHIncludeDirective prepends the Include directive to home/.ssh/config if not already present.
var AddSSHIncludeDirective = include.AddSSHIncludeDirective

// RemoveSSHIncludeDirective deletes matching Include directives from home/.ssh/config.
var RemoveSSHIncludeDirective = include.RemoveSSHIncludeDirective

// HasSSHIncludeDirective reports whether home/.ssh/config already contains the exact "Include <includePath>" line.
var HasSSHIncludeDirective = include.HasSSHIncludeDirective

// ParseHostConfig extracts the fields which RenderHostConfig writes back out of ssh_config content.
var ParseHostConfig = hostconfig.Parse

// RenderHostConfig produces the ssh_config content for spec without touching the filesystem.
var RenderHostConfig = hostconfig.Render

// WriteHostConfig renders one Host block per spec.Nodes entry to home/.ssh/ssh_<configName>.
var WriteHostConfig = hostconfig.Write

// PollBudget bounds the wall-clock time ScanKnownHosts spends retrying one host.
// PollDialTimeout bounds each dial attempt and PollInterval separates attempts.
// All three are variables a test can shrink instead of constants.
var (
	PollBudget      = 150 * time.Second
	PollDialTimeout = 2 * time.Second
	PollInterval    = 1 * time.Second
)

// ScanKnownHosts queries SSH host keys for given hosts in parallel and writes the results to
// home/.ssh/known_hosts_<configName>. ScanKnownHosts retries within PollBudget when poll is true.
func ScanKnownHosts(ctx context.Context, home, configName string, poll bool, hosts []string, out Logger) error {
	return knownhosts.ScanKnownHosts(ctx, home, configName, poll, hosts, PollBudget, PollDialTimeout, PollInterval, out)
}

// WaitForHostsReachable retries a TCP dial and SSH handshake against every host in parallel
// within PollBudget. WaitForHostsReachable discards the key material from each handshake and
// neither records nor trusts any received host key.
func WaitForHostsReachable(ctx context.Context, hosts []string, out Logger) error {
	return knownhosts.WaitForHostsReachable(ctx, hosts, PollBudget, PollDialTimeout, PollInterval, out)
}
