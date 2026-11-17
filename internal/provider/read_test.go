package provider

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// stateFor materialises a tfsdk.State containing model, the only mechanism available for driving
// the Read method of a resource without a live Terraform process.
func stateFor(t *testing.T, r resource.Resource, model any) tfsdk.State {
	t.Helper()
	ctx := context.Background()
	s := resourceSchema(t, r)
	state := tfsdk.State{
		Schema: s,
		Raw:    tftypes.NewValue(s.Type().TerraformType(ctx), nil),
	}
	if diags := state.Set(ctx, model); diags.HasError() {
		t.Fatalf("build state: %v", diags)
	}
	return state
}

func readResource(t *testing.T, r resource.Resource, state tfsdk.State) *resource.ReadResponse {
	t.Helper()
	resp := &resource.ReadResponse{State: state}
	r.Read(context.Background(), resource.ReadRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %v", resp.Diagnostics)
	}
	return resp
}

func stateIsRemoved(resp *resource.ReadResponse) bool {
	return resp.State.Raw.IsNull()
}

// A private key cannot be recovered from its public half. Losing either file MUST drop the
// resource from state, allowing the next apply to regenerate a complete pair.
func TestIdentityKeyReadRemovesStateOnPartialPair(t *testing.T) {
	cases := []string{"private", "public", "both"}
	for _, missing := range cases {
		t.Run(missing, func(t *testing.T) {
			dir := t.TempDir()
			privatePath := filepath.Join(dir, "id_test")
			publicPath := privatePath + ".pub"
			writeFixture(t, privatePath, "private")
			writeFixture(t, publicPath, "public")

			if missing == "private" || missing == "both" {
				removeFixture(t, privatePath)
			}
			if missing == "public" || missing == "both" {
				removeFixture(t, publicPath)
			}

			r := NewIdentityKeyResource()
			state := validIdentityKeyState(t, r, privatePath, publicPath)

			if !stateIsRemoved(readResource(t, r, state)) {
				t.Errorf("state retained despite the %s half missing; state MUST be removed", missing)
			}
		})
	}
}

func TestIdentityKeyReadRetainsStateWhenBothHalvesPresent(t *testing.T) {
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "id_test")
	writeFixture(t, privatePath, "private")
	writeFixture(t, privatePath+".pub", "public")

	r := NewIdentityKeyResource()
	state := validIdentityKeyState(t, r, privatePath, privatePath+".pub")

	if stateIsRemoved(readResource(t, r, state)) {
		t.Errorf("state removed despite both halves existing; state MUST be retained")
	}
}

// A host config file edited out of band MUST surface as drift rather than being reported as
// converged merely because the path still exists.
func TestHostConfigReadDetectsOutOfBandEdit(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "ssh_cluster")
	writeFixture(t, configPath, "Host tampered\n  HostName 192.168.1.1\n")

	r := NewHostConfigResource()
	state := validHostConfigState(t, r, configPath)

	resp := readResource(t, r, state)
	if stateIsRemoved(resp) {
		t.Fatalf("Read removed the resource state entirely; drift MUST surface through the tracked attributes instead")
	}

	var refreshed hostConfigModel
	if diags := resp.State.Get(context.Background(), &refreshed); diags.HasError() {
		t.Fatalf("read refreshed state: %v", diags)
	}
	if refreshed.Nodes[0].Hostname.ValueString() == "10.0.0.1" {
		t.Errorf("Read reported the stale hostname unchanged; the out-of-band edit MUST be reflected as drift")
	}
}

func TestHostConfigReadRemovesStateWhenFileMissing(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "ssh_cluster")

	r := NewHostConfigResource()
	state := validHostConfigState(t, r, configPath)

	if !stateIsRemoved(readResource(t, r, state)) {
		t.Errorf("state retained despite an absent config file; state MUST be removed")
	}
}

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func removeFixture(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove %s: %v", path, err)
	}
}

func stringValue(s string) types.String { return types.StringValue(s) }

func boolValue(b bool) types.Bool { return types.BoolValue(b) }
