// Package sshops re-exports SSH key generation, host config, include, known hosts, and connectivity helpers.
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

type Level = logging.Level

const (
	Info  = logging.Info
	Step  = logging.Step
	Task  = logging.Task
	Warn  = logging.Warn
	Error = logging.Error
	OK    = logging.OK
)

type Logger = logging.Logger

type StreamLogger = logging.StreamLogger

type HostConfigNode = hostconfig.Node

type HostConfigSpec = hostconfig.Spec

var KeyExists = keygen.KeyExists

var GenerateKey = keygen.GenerateKey

var IdentityKeyAlgorithm = keygen.IdentityKeyAlgorithm

var VerifyConnectivity = verify.VerifyConnectivity

var AddSSHIncludeDirective = include.AddSSHIncludeDirective

var RemoveSSHIncludeDirective = include.RemoveSSHIncludeDirective

var HasSSHIncludeDirective = include.HasSSHIncludeDirective

var ParseHostConfig = hostconfig.Parse

var RenderHostConfig = hostconfig.Render

var WriteHostConfig = hostconfig.Write

// PollBudget, PollDialTimeout, and PollInterval remain mutable variables to allow tests to shrink wait times.
var (
	PollBudget      = 150 * time.Second
	PollDialTimeout = 2 * time.Second
	PollInterval    = 1 * time.Second
)

func ScanKnownHosts(ctx context.Context, home, configName string, poll bool, hosts []string, out Logger) error {
	return knownhosts.ScanKnownHosts(ctx, home, configName, poll, hosts, PollBudget, PollDialTimeout, PollInterval, out)
}

// WaitForHostsReachable polls SSH handshakes within PollBudget and discards received host keys without writing known_hosts.
func WaitForHostsReachable(ctx context.Context, hosts []string, out Logger) error {
	return knownhosts.WaitForHostsReachable(ctx, hosts, PollBudget, PollDialTimeout, PollInterval, out)
}
