package provider

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func skipWhenRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("a permission-denied assertion cannot hold for the root user")
	}
}

func readResourceAllowingDiagnostics(t *testing.T, r resource.Resource, state tfsdk.State) *resource.ReadResponse {
	t.Helper()
	resp := &resource.ReadResponse{State: state}
	r.Read(context.Background(), resource.ReadRequest{State: state}, resp)
	return resp
}

func denyTraversal(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatalf("chmod %s: %v", dir, err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

var readPermissionCases = []struct {
	name  string
	build func(t *testing.T, sshDir string) (resource.Resource, tfsdk.State)
}{
	{
		name: "identity_key",
		build: func(t *testing.T, sshDir string) (resource.Resource, tfsdk.State) {
			privatePath := filepath.Join(sshDir, "id_test")
			writeFixture(t, privatePath, "private")
			writeFixture(t, privatePath+".pub", "public")
			r := NewIdentityKeyResource()
			return r, validIdentityKeyState(t, r, privatePath, privatePath+".pub")
		},
	},
	{
		name: "known_host",
		build: func(t *testing.T, sshDir string) (resource.Resource, tfsdk.State) {
			knownHostsPath := filepath.Join(sshDir, "known_hosts_myconfig")
			writeFixture(t, knownHostsPath, "trusted.example.com ssh-ed25519 AAAA\n")
			r := NewKnownHostResource()
			return r, stateFor(t, r, &knownHostModel{
				ConfigName:     stringValue("myconfig"),
				Hosts:          listValue(t, "trusted.example.com"),
				Poll:           boolValue(false),
				KnownHostsPath: stringValue(knownHostsPath),
			})
		},
	},
	{
		name: "host_config",
		build: func(t *testing.T, sshDir string) (resource.Resource, tfsdk.State) {
			configPath := filepath.Join(sshDir, "ssh_cluster")
			writeFixture(t, configPath, "Host node-0\n  HostName 10.0.0.1\n")
			r := NewHostConfigResource()
			return r, validHostConfigState(t, r, configPath)
		},
	},
}

func TestReadReportsDiagnosticOnPermissionDeniedRatherThanRemovingState(t *testing.T) {
	for _, tc := range readPermissionCases {
		t.Run(tc.name, func(t *testing.T) {
			skipWhenRoot(t)
			base := t.TempDir()
			sshDir := filepath.Join(base, "ssh")
			if err := os.MkdirAll(sshDir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			r, state := tc.build(t, sshDir)
			denyTraversal(t, sshDir)

			resp := readResourceAllowingDiagnostics(t, r, state)
			if stateIsRemoved(resp) {
				t.Errorf("permission-denied read removed resource state; state MUST be retained during read failures")
			}
			if !resp.Diagnostics.HasError() {
				t.Errorf("permission-denied read reported no diagnostics; error diagnostic MUST be returned")
			}
		})
	}
}

func TestKnownHostReadRemovesStateWhenFileMissing(t *testing.T) {
	base := t.TempDir()

	r := NewKnownHostResource()
	state := stateFor(t, r, &knownHostModel{
		ConfigName:     stringValue("myconfig"),
		Hosts:          listValue(t, "trusted.example.com"),
		Poll:           boolValue(false),
		KnownHostsPath: stringValue(filepath.Join(base, "known_hosts_myconfig")),
	})

	resp := readResource(t, r, state)
	if !stateIsRemoved(resp) {
		t.Errorf("resource state retained for missing known_hosts file; state MUST be removed from tracking")
	}
}

func deleteResource(t *testing.T, r resource.Resource, state tfsdk.State) *resource.DeleteResponse {
	t.Helper()
	resp := &resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	return resp
}

var configIncludeDeleteTolerationCases = []struct {
	name        string
	includePath types.String
}{
	{"null_include_path", types.StringNull()},
	{"malformed_include_path", stringValue("/tmp/ssh_managed\n  ProxyCommand evil")},
}

// HOME is sandboxed because Delete calls os.UserHomeDir and ignores ConfigPath in state.
func TestConfigIncludeDeleteTolerates(t *testing.T) {
	for _, tc := range configIncludeDeleteTolerationCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			r := NewConfigIncludeResource()
			state := stateFor(t, r, &configIncludeModel{
				IncludePath: tc.includePath,
				ConfigPath:  stringValue("/home/operator/.ssh/config"),
			})

			resp := deleteResource(t, r, state)
			if resp.Diagnostics.HasError() {
				t.Errorf("Delete operation with %s emitted diagnostics: %v; operation MUST complete without diagnostics", tc.name, resp.Diagnostics)
			}
		})
	}
}

func listValue(t *testing.T, elems ...string) types.List {
	t.Helper()
	values := make([]types.String, len(elems))
	for i, e := range elems {
		values[i] = types.StringValue(e)
	}
	list, diags := types.ListValueFrom(context.Background(), types.StringType, values)
	if diags.HasError() {
		t.Fatalf("build list value: %v", diags)
	}
	return list
}
