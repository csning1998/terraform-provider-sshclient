package sshops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nodesFixture() []HostConfigNode {
	return []HostConfigNode{{Alias: "node-0", Hostname: "10.0.0.1", User: "operator"}}
}

// A config carrying no Host block does not contribute anything to ~/.ssh/config yet still
// occupies an Include directive, which hides the configuration mistake from the operator.
func TestWriteHostConfigRejectsEmptyNodeList(t *testing.T) {
	home := t.TempDir()

	if path, err := WriteHostConfig(home, "cluster", HostConfigSpec{Nodes: nil}); err == nil {
		t.Fatalf("WriteHostConfig with no nodes returned (%q, nil); a non-nil error MUST be returned", path)
	}
	assertNoFilesUnder(t, home)
}

// An empty field renders a directive with no value, which OpenSSH rejects when parsing the
// whole file, disabling every Host block the file carries.
func TestWriteHostConfigRejectsEmptyFields(t *testing.T) {
	cases := map[string]HostConfigSpec{
		"alias":            {Nodes: []HostConfigNode{{Alias: "", Hostname: "10.0.0.1", User: "operator"}}, IdentityFile: "/key", KnownHostsFile: "/known"},
		"hostname":         {Nodes: []HostConfigNode{{Alias: "node-0", Hostname: "", User: "operator"}}, IdentityFile: "/key", KnownHostsFile: "/known"},
		"user":             {Nodes: []HostConfigNode{{Alias: "node-0", Hostname: "10.0.0.1", User: ""}}, IdentityFile: "/key", KnownHostsFile: "/known"},
		"identity_file":    {Nodes: nodesFixture(), IdentityFile: "", KnownHostsFile: "/known"},
		"known_hosts_file": {Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: ""},
	}

	for field, spec := range cases {
		t.Run(field, func(t *testing.T) {
			home := t.TempDir()
			if path, err := WriteHostConfig(home, "cluster", spec); err == nil {
				t.Fatalf("WriteHostConfig with an empty %s returned (%q, nil); a non-nil error MUST be returned", field, path)
			}
		})
	}
}

// ssh resolves a repeated alias to the first matching block, silently discarding the second.
func TestWriteHostConfigRejectsDuplicateAliases(t *testing.T) {
	home := t.TempDir()
	spec := HostConfigSpec{
		Nodes: []HostConfigNode{
			{Alias: "node-0", Hostname: "10.0.0.1", User: "operator"},
			{Alias: "node-0", Hostname: "10.0.0.2", User: "operator"},
		},
		IdentityFile:   "/key",
		KnownHostsFile: "/known",
	}

	if path, err := WriteHostConfig(home, "cluster", spec); err == nil {
		t.Fatalf("WriteHostConfig with a duplicate alias returned (%q, nil); a non-nil error MUST be returned", path)
	}
}

func TestWriteHostConfigLeavesNoTemporaryFiles(t *testing.T) {
	home := t.TempDir()
	spec := HostConfigSpec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}

	if _, err := WriteHostConfig(home, "cluster", spec); err != nil {
		t.Fatalf("WriteHostConfig: %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(home, ".ssh"))
	if err != nil {
		t.Fatalf("read .ssh: %v", err)
	}
	for _, entry := range entries {
		if entry.Name() != "ssh_cluster" {
			t.Errorf(".ssh directory contains %q; only ssh_cluster MUST be retained", entry.Name())
		}
	}
}

// An operator may symlink a managed config into a dotfiles repository. An atomic replace MUST
// write through the link rather than over the link.
func TestWriteHostConfigPreservesSymlinkedTarget(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(home, "dotfiles_ssh_cluster")
	if err := os.WriteFile(target, []byte("placeholder\n"), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	configPath := filepath.Join(sshDir, "ssh_cluster")
	if err := os.Symlink(target, configPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	spec := HostConfigSpec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}
	if _, err := WriteHostConfig(home, "cluster", spec); err != nil {
		t.Fatalf("WriteHostConfig: %v", err)
	}

	info, err := os.Lstat(configPath)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("ssh_cluster is no longer a symlink; the operator's link MUST be retained")
	}
	if !strings.Contains(readFileString(t, target), "Host node-0") {
		t.Errorf("symlink target was not written through; the rendered config MUST exist at the link target")
	}
}

func TestWriteHostConfigOverwritesPreviousContentEntirely(t *testing.T) {
	home := t.TempDir()
	twoNodes := HostConfigSpec{
		Nodes: []HostConfigNode{
			{Alias: "node-0", Hostname: "10.0.0.1", User: "operator"},
			{Alias: "node-1", Hostname: "10.0.0.2", User: "operator"},
		},
		IdentityFile:   "/key",
		KnownHostsFile: "/known",
	}
	if _, err := WriteHostConfig(home, "cluster", twoNodes); err != nil {
		t.Fatalf("first WriteHostConfig: %v", err)
	}

	oneNode := HostConfigSpec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}
	path, err := WriteHostConfig(home, "cluster", oneNode)
	if err != nil {
		t.Fatalf("second WriteHostConfig: %v", err)
	}

	if strings.Contains(readFileString(t, path), "node-1") {
		t.Errorf("removed node survives in the rewritten config; the file MUST be fully replaced")
	}
}
