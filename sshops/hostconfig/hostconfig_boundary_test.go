package hostconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

func nodesFixture() []Node {
	return []Node{{Alias: "node-0", Hostname: "10.0.0.1", User: "operator"}}
}

func TestWriteHostConfigRejectsEmptyHome(t *testing.T) {
	t.Chdir(t.TempDir())
	spec := Spec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}

	if _, err := Write("", "cluster", spec); err == nil {
		t.Fatalf("Write(\"\", ...) returned a nil error; a non-nil error MUST be returned")
	}
	testutil.AssertCWDHasNoSSHDir(t)
}

func TestWriteHostConfigRejectsNewlineInEveryField(t *testing.T) {
	injection := "10.0.0.1\n  ProxyCommand /bin/sh -c curl-attacker"
	cases := map[string]Spec{
		"alias":            {Nodes: []Node{{Alias: injection, Hostname: "10.0.0.1", User: "operator"}}},
		"hostname":         {Nodes: []Node{{Alias: "ok", Hostname: injection, User: "operator"}}},
		"user":             {Nodes: []Node{{Alias: "ok", Hostname: "10.0.0.1", User: injection}}},
		"identity_file":    {Nodes: []Node{{Alias: "ok", Hostname: "10.0.0.1", User: "operator"}}, IdentityFile: injection},
		"known_hosts_file": {Nodes: []Node{{Alias: "ok", Hostname: "10.0.0.1", User: "operator"}}, KnownHostsFile: injection},
	}

	for field, spec := range cases {
		t.Run(field, func(t *testing.T) {
			home := t.TempDir()
			path, err := Write(home, "myconfig", spec)
			if err == nil {
				t.Fatalf("Write with a newline in %s returned (%q, nil); a non-nil error MUST be returned", field, path)
			}
			if _, statErr := os.Stat(filepath.Join(home, ".ssh", "ssh_myconfig")); !os.IsNotExist(statErr) {
				t.Errorf("rejected spec still produced a config file, stat err = %v", statErr)
			}
		})
	}
}

func TestWriteHostConfigRejectsCarriageReturnInField(t *testing.T) {
	home := t.TempDir()
	spec := Spec{Nodes: []Node{{Alias: "ok", Hostname: "10.0.0.1\r  ProxyCommand evil", User: "operator"}}}

	if path, err := Write(home, "myconfig", spec); err == nil {
		t.Fatalf("Write with a carriage return returned (%q, nil); a non-nil error MUST be returned", path)
	}
}

func TestWriteHostConfigRejectsTraversalInConfigName(t *testing.T) {
	for _, configName := range []string{"../escaped", "../../escaped", "sub/escaped", "..", ""} {
		t.Run(configName, func(t *testing.T) {
			home := t.TempDir()
			if path, err := Write(home, configName, Spec{
				Nodes: []Node{{Alias: "ok", Hostname: "10.0.0.1", User: "operator"}},
			}); err == nil {
				t.Fatalf("Write(configName=%q) returned (%q, nil); a non-nil error MUST be returned", configName, path)
			}
		})
	}
}

func TestWriteHostConfigRejectsEmptyNodeList(t *testing.T) {
	home := t.TempDir()

	if path, err := Write(home, "cluster", Spec{Nodes: nil}); err == nil {
		t.Fatalf("Write with no nodes returned (%q, nil); a non-nil error MUST be returned", path)
	}
	testutil.AssertNoFilesUnder(t, home)
}

func TestWriteHostConfigRejectsEmptyFields(t *testing.T) {
	cases := map[string]Spec{
		"alias":            {Nodes: []Node{{Alias: "", Hostname: "10.0.0.1", User: "operator"}}, IdentityFile: "/key", KnownHostsFile: "/known"},
		"hostname":         {Nodes: []Node{{Alias: "node-0", Hostname: "", User: "operator"}}, IdentityFile: "/key", KnownHostsFile: "/known"},
		"user":             {Nodes: []Node{{Alias: "node-0", Hostname: "10.0.0.1", User: ""}}, IdentityFile: "/key", KnownHostsFile: "/known"},
		"identity_file":    {Nodes: nodesFixture(), IdentityFile: "", KnownHostsFile: "/known"},
		"known_hosts_file": {Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: ""},
	}

	for field, spec := range cases {
		t.Run(field, func(t *testing.T) {
			home := t.TempDir()
			if path, err := Write(home, "cluster", spec); err == nil {
				t.Fatalf("Write with an empty %s returned (%q, nil); a non-nil error MUST be returned", field, path)
			}
		})
	}
}

func TestWriteHostConfigRejectsDuplicateAliases(t *testing.T) {
	home := t.TempDir()
	spec := Spec{
		Nodes: []Node{
			{Alias: "node-0", Hostname: "10.0.0.1", User: "operator"},
			{Alias: "node-0", Hostname: "10.0.0.2", User: "operator"},
		},
		IdentityFile:   "/key",
		KnownHostsFile: "/known",
	}

	if path, err := Write(home, "cluster", spec); err == nil {
		t.Fatalf("Write with a duplicate alias returned (%q, nil); a non-nil error MUST be returned", path)
	}
}

func TestWriteHostConfigLeavesNoTemporaryFiles(t *testing.T) {
	home := t.TempDir()
	spec := Spec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}

	if _, err := Write(home, "cluster", spec); err != nil {
		t.Fatalf("Write: %v", err)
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

	spec := Spec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}
	if _, err := Write(home, "cluster", spec); err != nil {
		t.Fatalf("Write: %v", err)
	}

	info, err := os.Lstat(configPath)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("ssh_cluster is no longer a symlink; the link of the operator MUST be retained")
	}
	if !strings.Contains(testutil.ReadFileString(t, target), "Host node-0") {
		t.Errorf("symlink target was not written through; the rendered config MUST exist at the link target")
	}
}

func TestWriteHostConfigOverwritesPreviousContentEntirely(t *testing.T) {
	home := t.TempDir()
	twoNodes := Spec{
		Nodes: []Node{
			{Alias: "node-0", Hostname: "10.0.0.1", User: "operator"},
			{Alias: "node-1", Hostname: "10.0.0.2", User: "operator"},
		},
		IdentityFile:   "/key",
		KnownHostsFile: "/known",
	}
	if _, err := Write(home, "cluster", twoNodes); err != nil {
		t.Fatalf("first Write: %v", err)
	}

	oneNode := Spec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}
	path, err := Write(home, "cluster", oneNode)
	if err != nil {
		t.Fatalf("second Write: %v", err)
	}

	if strings.Contains(testutil.ReadFileString(t, path), "node-1") {
		t.Errorf("removed node survives in the rewritten config; the file MUST be fully replaced")
	}
}

func TestWriteHostConfigRejectsSymlinkEscapingHome(t *testing.T) {
	home := t.TempDir()
	linkPath := filepath.Join(home, ".ssh", "ssh_cluster")
	target, original := testutil.OutsideBoundaryTarget(t, home, linkPath)

	spec := Spec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}
	if _, err := Write(home, "cluster", spec); err == nil {
		t.Fatalf("Write through a symlink escaping the home directory returned a nil error; a non-nil error MUST be returned")
	}

	if got := testutil.ReadFileString(t, target); got != original {
		t.Errorf("outside target contains %q; content MUST remain byte identical to %q", got, original)
	}
}
