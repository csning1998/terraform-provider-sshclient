package provider

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops"
)

// importIdentityKey drives ImportState the way Terraform does: an empty starting state
// populated entirely by the ID string.
func importIdentityKey(t *testing.T, r resource.ResourceWithImportState, id string) *resource.ImportStateResponse {
	t.Helper()
	resp := &resource.ImportStateResponse{State: stateFor(t, r, &identityKeyModel{})}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: id}, resp)
	return resp
}

// A pre-existing key file left over from a lost state file does not have a supported recovery
// path without ImportState. Import MUST recover the full resource shape for every algorithm
// this provider generates, detecting the algorithm from the key material rather than guessing.
func TestIdentityKeyImportStateRecoversKeyPair(t *testing.T) {
	for _, algorithm := range []string{"ed25519", "rsa"} {
		t.Run(algorithm, func(t *testing.T) {
			assertIdentityKeyImportRecoversKeyPair(t, algorithm)
		})
	}
}

func assertIdentityKeyImportRecoversKeyPair(t *testing.T, algorithm string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	name := "id_imported_" + algorithm
	if _, err := sshops.GenerateKey(home, name, algorithm, false, discardTestLogger()); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	r := NewIdentityKeyResource().(resource.ResourceWithImportState)
	resp := importIdentityKey(t, r, name)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState: %v", resp.Diagnostics)
	}

	var data identityKeyModel
	if diags := resp.State.Get(context.Background(), &data); diags.HasError() {
		t.Fatalf("read imported state: %v", diags)
	}
	assertRecoveredIdentityKeyModel(t, data, home, name, algorithm)
}

func assertRecoveredIdentityKeyModel(t *testing.T, data identityKeyModel, home, name, algorithm string) {
	t.Helper()
	if data.Name.ValueString() != name {
		t.Errorf("name = %q; %q MUST be recovered", data.Name.ValueString(), name)
	}
	if data.Algorithm.ValueString() != algorithm {
		t.Errorf("algorithm = %q; %q MUST be detected from the public key, not guessed", data.Algorithm.ValueString(), algorithm)
	}
	wantPriv := filepath.Join(home, ".ssh", name)
	if data.PrivateKeyPath.ValueString() != wantPriv {
		t.Errorf("private_key_path = %q; %q MUST be recovered", data.PrivateKeyPath.ValueString(), wantPriv)
	}
	if data.PublicKeyPath.ValueString() != wantPriv+".pub" {
		t.Errorf("public_key_path = %q; %q MUST be recovered", data.PublicKeyPath.ValueString(), wantPriv+".pub")
	}
}

func TestIdentityKeyImportStateRejectsMissingKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	r := NewIdentityKeyResource().(resource.ResourceWithImportState)
	resp := importIdentityKey(t, r, "does_not_exist")
	if !resp.Diagnostics.HasError() {
		t.Fatal("ImportState for an absent key reported no diagnostics; an error diagnostic MUST be returned")
	}
}

func TestIdentityKeyImportStateRejectsOrphanedPrivateKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	writeFixture(t, filepath.Join(home, ".ssh", "id_orphan"), "private only")

	r := NewIdentityKeyResource().(resource.ResourceWithImportState)
	resp := importIdentityKey(t, r, "id_orphan")
	if !resp.Diagnostics.HasError() {
		t.Fatal("ImportState for a private key missing its public half reported no diagnostics; an error diagnostic MUST be returned")
	}
}

// An import ID containing a path separator or a "." / ".." segment MUST be rejected rather than
// resolved through filepath.Join, the same path-escape guard GenerateKey already applies to a
// caller-supplied name.
func TestIdentityKeyImportStateRejectsPathEscapingID(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	r := NewIdentityKeyResource().(resource.ResourceWithImportState)
	for _, id := range []string{"../outside", "sub/dir", "sub\\dir", ".", ".."} {
		resp := importIdentityKey(t, r, id)
		if !resp.Diagnostics.HasError() {
			t.Errorf("ImportState(%q) reported no diagnostics; a path-escaping ID MUST be rejected", id)
		}
	}
}

// Import MUST leave the resource in a state Read retains, confirming the recovered shape
// matches what Read expects rather than producing an artifact only ImportState itself accepts.
func TestIdentityKeyImportStateThenReadRetainsState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if _, err := sshops.GenerateKey(home, "id_roundtrip", "ed25519", false, discardTestLogger()); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	r := NewIdentityKeyResource().(resource.ResourceWithImportState)
	resp := importIdentityKey(t, r, "id_roundtrip")
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState: %v", resp.Diagnostics)
	}

	if stateIsRemoved(readResource(t, r.(resource.Resource), resp.State)) {
		t.Errorf("Read immediately after ImportState removed the resource; imported state MUST be retained")
	}
}

func discardTestLogger() sshops.StreamLogger {
	return sshops.StreamLogger{Out: io.Discard, ErrOut: io.Discard}
}
