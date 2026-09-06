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

// readResourceAllowingDiagnostics drives Read without failing on a diagnostic, unlike
// readResource, letting a test inspect whether Read reported an error rather than silently
// removing the resource.
func readResourceAllowingDiagnostics(t *testing.T, r resource.Resource, state tfsdk.State) *resource.ReadResponse {
	t.Helper()
	resp := &resource.ReadResponse{State: state}
	r.Read(context.Background(), resource.ReadRequest{State: state}, resp)
	return resp
}

// denyTraversal forces every path under dir to fail with EACCES on stat and open, modelling a
// transient permission fault distinct from the path never having existed.
func denyTraversal(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatalf("chmod %s: %v", dir, err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

// readPermissionCases carries only what differs per resource: how to seed its fixture files
// and how to build its state. Adding a resource to this narrowing behavior means appending one
// entry here, not writing a new test function.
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

// A transient permission fault MUST NOT be treated as the resource being gone because the next
// apply would unnecessarily recreate and overwrite an existing file once access is restored.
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

// A genuinely absent path MUST still remove the resource, the known_host counterpart to
// TestIdentityKeyReadRemovesStateOnPartialPair and TestHostConfigReadRemovesStateWhenFileMissing.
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

// configIncludeDeleteTolerationCases carries two input shapes for which no directive could
// ever have been written: a null include_path (for example after a partial import), and a
// newline-carrying path sshops.RemoveSSHIncludeDirective rejects. Neither blocks deletion.
var configIncludeDeleteTolerationCases = []struct {
	name        string
	includePath types.String
}{
	{"null_include_path", types.StringNull()},
	{"malformed_include_path", stringValue("/tmp/ssh_managed\n  ProxyCommand evil")},
}

// Delete resolves its config file location via os.UserHomeDir(), ignoring ConfigPath in
// state. HOME MUST be sandboxed in this test because an unsandboxed run touches the real
// developer machine.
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
