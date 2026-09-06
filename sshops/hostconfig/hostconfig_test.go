package hostconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteHostConfigPathUsesSSHPrefixConvention(t *testing.T) {
	home := t.TempDir()
	spec := Spec{
		Nodes:          []Node{{Alias: "node-a", Hostname: "10.0.0.1", User: "operator"}},
		IdentityFile:   "/home/tester/.ssh/id_ed25519_cluster",
		KnownHostsFile: "/home/tester/.ssh/known_hosts_cluster",
	}

	got, err := Write(home, "cluster", spec)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	want := filepath.Join(home, ".ssh", "ssh_cluster")
	if got != want {
		t.Errorf("Write returned %q; %q MUST be returned", got, want)
	}
	if _, statErr := os.Stat(want); statErr != nil {
		t.Errorf("config file not written at %s: %v", want, statErr)
	}
}

func TestWriteHostConfigRendersOneBlockPerNode(t *testing.T) {
	home := t.TempDir()
	spec := Spec{
		Nodes: []Node{
			{Alias: "node-a", Hostname: "10.0.0.1", User: "operator"},
			{Alias: "node-b", Hostname: "10.0.0.2", User: "operator"},
		},
		IdentityFile:           "/home/tester/.ssh/id_ed25519_cluster",
		KnownHostsFile:         "/home/tester/.ssh/known_hosts_cluster",
		StrictHostKeyChecking:  true,
		PasswordAuthentication: false,
	}

	path, err := Write(home, "cluster", spec)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	content := string(data)

	for _, want := range []string{
		"Host node-a", "HostName 10.0.0.1",
		"Host node-b", "HostName 10.0.0.2",
		"IdentityFile /home/tester/.ssh/id_ed25519_cluster",
		"UserKnownHostsFile /home/tester/.ssh/known_hosts_cluster",
		"StrictHostKeyChecking yes",
		"PasswordAuthentication no",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("config content contains %q; content MUST contain %q", content, want)
		}
	}
}

func TestWriteHostConfigPasswordAuthenticationTrueRendersYes(t *testing.T) {
	home := t.TempDir()
	spec := Spec{
		Nodes:                  []Node{{Alias: "node-a", Hostname: "10.0.0.1", User: "operator"}},
		IdentityFile:           "/home/tester/.ssh/id_ed25519_cluster",
		KnownHostsFile:         "/home/tester/.ssh/known_hosts_cluster",
		PasswordAuthentication: true,
	}

	path, err := Write(home, "cluster", spec)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(string(data), "PasswordAuthentication yes") {
		t.Errorf("config content contains %q; content MUST contain \"PasswordAuthentication yes\"", string(data))
	}
}

func TestWriteHostConfigStrictHostKeyCheckingFalseRendersNo(t *testing.T) {
	home := t.TempDir()
	spec := Spec{
		Nodes:                 []Node{{Alias: "node-a", Hostname: "10.0.0.1", User: "operator"}},
		IdentityFile:          "/home/tester/.ssh/id_ed25519_cluster",
		KnownHostsFile:        "/home/tester/.ssh/known_hosts_cluster",
		StrictHostKeyChecking: false,
	}

	path, err := Write(home, "cluster", spec)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(string(data), "StrictHostKeyChecking no") {
		t.Errorf("config content contains %q; content MUST contain \"StrictHostKeyChecking no\"", string(data))
	}
}

func TestWriteHostConfigOverwritesPreviousContent(t *testing.T) {
	home := t.TempDir()
	if _, err := Write(home, "cluster", Spec{
		Nodes:          []Node{{Alias: "stale-node", Hostname: "10.0.0.9", User: "operator"}},
		IdentityFile:   "/home/tester/.ssh/id_ed25519_cluster",
		KnownHostsFile: "/home/tester/.ssh/known_hosts_cluster",
	}); err != nil {
		t.Fatalf("first Write: %v", err)
	}

	path, err := Write(home, "cluster", Spec{
		Nodes:          []Node{{Alias: "node-a", Hostname: "10.0.0.1", User: "operator"}},
		IdentityFile:   "/home/tester/.ssh/id_ed25519_cluster",
		KnownHostsFile: "/home/tester/.ssh/known_hosts_cluster",
	})
	if err != nil {
		t.Fatalf("second Write: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if strings.Contains(string(data), "stale-node") {
		t.Errorf("config content contains %q; no trace of the previous write's node MUST remain", string(data))
	}
}

func TestWriteHostConfigCreatesMissingSSHDir(t *testing.T) {
	home := t.TempDir() // .ssh is NOT pre-created

	path, err := Write(home, "cluster", Spec{
		Nodes:          []Node{{Alias: "node-a", Hostname: "10.0.0.1", User: "operator"}},
		IdentityFile:   "/home/tester/.ssh/id_ed25519_cluster",
		KnownHostsFile: "/home/tester/.ssh/known_hosts_cluster",
	})
	if err != nil {
		t.Fatalf("Write with no pre-existing .ssh dir: %v", err)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Errorf("config file not written at %s: %v", path, statErr)
	}
}
