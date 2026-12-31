package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
)

func validIdentityKeyState(t *testing.T, r resource.Resource, privatePath, publicPath string) tfsdk.State {
	t.Helper()
	return stateFor(t, r, &identityKeyModel{
		Name:           stringValue("id_test"),
		Algorithm:      stringValue("ed25519"),
		PrivateKeyPath: stringValue(privatePath),
		PublicKeyPath:  stringValue(publicPath),
	})
}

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
