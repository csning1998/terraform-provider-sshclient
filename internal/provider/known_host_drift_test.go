package provider

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
)

func validKnownHostState(t *testing.T, r resource.Resource, knownHostsPath, contentHash string) tfsdk.State {
	t.Helper()
	return stateFor(t, r, &knownHostModel{
		ConfigName:     stringValue("myconfig"),
		Hosts:          listValue(t, "trusted.example.com"),
		Poll:           boolValue(false),
		KnownHostsPath: stringValue(knownHostsPath),
		ContentHash:    stringValue(contentHash),
	})
}

func TestKnownHostReadRemovesStateWhenContentChangesOutOfBand(t *testing.T) {
	cases := []struct {
		name    string
		changed string
	}{
		{"rotated", "trusted.example.com ssh-ed25519 AAAArotatedkeymateria\n"},
		{"emptied", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "known_hosts_myconfig")
			original := "trusted.example.com ssh-ed25519 AAAAoriginal\n"
			writeFixture(t, path, original)

			r := NewKnownHostResource()
			state := validKnownHostState(t, r, path, knownHostsContentHash(t, original))

			writeFixture(t, path, tc.changed)
			if !stateIsRemoved(readResource(t, r, state)) {
				t.Errorf("known_hosts content changed out of band (%s) but state was retained; state MUST be removed so the next apply rescans and overwrites the stale trust material", tc.name)
			}
		})
	}
}

func TestKnownHostReadRetainsStateWhenContentUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts_myconfig")
	content := "trusted.example.com ssh-ed25519 AAAAstable\n"
	writeFixture(t, path, content)

	r := NewKnownHostResource()
	state := validKnownHostState(t, r, path, knownHostsContentHash(t, content))

	if stateIsRemoved(readResource(t, r, state)) {
		t.Errorf("state removed despite known_hosts content matching the recorded hash; state MUST be retained")
	}
}

func TestKnownHostReadAdoptsContentWhenHashIsNullInState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts_myconfig")
	content := "trusted.example.com ssh-ed25519 AAAAlegacy\n"
	writeFixture(t, path, content)

	r := NewKnownHostResource()
	state := stateFor(t, r, &knownHostModel{
		ConfigName:     stringValue("myconfig"),
		Hosts:          listValue(t, "trusted.example.com"),
		Poll:           boolValue(false),
		KnownHostsPath: stringValue(path),
	})

	resp := readResource(t, r, state)
	if stateIsRemoved(resp) {
		t.Fatalf("state upgraded with no recorded content_hash MUST adopt the current file instead of being removed")
	}

	var refreshed knownHostModel
	if diags := resp.State.Get(context.Background(), &refreshed); diags.HasError() {
		t.Fatalf("read refreshed state: %v", diags)
	}
	if refreshed.ContentHash.ValueString() != knownHostsContentHash(t, content) {
		t.Errorf("content_hash was not populated from the current file content on adoption")
	}
}

func knownHostsContentHash(t *testing.T, content string) string {
	t.Helper()
	return knownHostsHash([]byte(content))
}
