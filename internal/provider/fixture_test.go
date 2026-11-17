package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
)

// validIdentityKeyState builds the state which a healthy sshclient_identity_key resource
// contains, varying only the two file paths which a caller supplies. Read tests in this
// package share this one definition of the shape.
func validIdentityKeyState(t *testing.T, r resource.Resource, privatePath, publicPath string) tfsdk.State {
	t.Helper()
	return stateFor(t, r, &identityKeyModel{
		Name:           stringValue("id_test"),
		Algorithm:      stringValue("ed25519"),
		PrivateKeyPath: stringValue(privatePath),
		PublicKeyPath:  stringValue(publicPath),
	})
}

// validHostConfigState builds the state which a healthy sshclient_host_config resource
// contains, varying only the config file path which a caller supplies.
func validHostConfigState(t *testing.T, r resource.Resource, configPath string) tfsdk.State {
	t.Helper()
	return stateFor(t, r, &hostConfigModel{
		ConfigName:             stringValue("cluster"),
		Nodes:                  []hostConfigNodeModel{{Alias: stringValue("node-0"), Hostname: stringValue("10.0.0.1"), User: stringValue("operator")}},
		IdentityFile:           stringValue("/key"),
		KnownHostsFile:         stringValue("/known"),
		StrictHostKeyChecking:  boolValue(true),
		PasswordAuthentication: boolValue(false),
		ConfigPath:             stringValue(configPath),
	})
}
