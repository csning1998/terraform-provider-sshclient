package sshops

import (
	"os"
	"testing"
)

func sampleHostConfigSpec() HostConfigSpec {
	return HostConfigSpec{
		Nodes: []HostConfigNode{
			{Alias: "node-0", Hostname: "10.0.0.1", User: "operator"},
			{Alias: "node-1", Hostname: "10.0.0.2", User: "operator"},
		},
		IdentityFile:           "/home/operator/.ssh/id_ed25519_cluster",
		KnownHostsFile:         "/home/operator/.ssh/known_hosts_cluster",
		StrictHostKeyChecking:  true,
		PasswordAuthentication: false,
	}
}

// Drift detection compares the file on disk against the content which the current state
// renders, which requires rendering to be reachable without performing a write.
func TestRenderHostConfigMatchesWriteHostConfigOutput(t *testing.T) {
	home := t.TempDir()
	spec := sampleHostConfigSpec()

	path, err := WriteHostConfig(home, "cluster", spec)
	if err != nil {
		t.Fatalf("WriteHostConfig: %v", err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read written config: %v", err)
	}

	rendered, err := RenderHostConfig(spec)
	if err != nil {
		t.Fatalf("RenderHostConfig: %v", err)
	}
	if rendered != string(written) {
		t.Errorf("RenderHostConfig returned %q; output MUST equal the exact bytes which WriteHostConfig produced %q", rendered, string(written))
	}
}

// An unstable rendering would report drift on every plan even when nothing changed.
func TestRenderHostConfigIsDeterministic(t *testing.T) {
	spec := sampleHostConfigSpec()

	first, err := RenderHostConfig(spec)
	if err != nil {
		t.Fatalf("RenderHostConfig: %v", err)
	}
	for i := 0; i < 5; i++ {
		again, againErr := RenderHostConfig(spec)
		if againErr != nil {
			t.Fatalf("RenderHostConfig repeat %d: %v", i, againErr)
		}
		if again != first {
			t.Fatalf("RenderHostConfig repeat %d returned %q; output MUST equal the first rendering %q", i, again, first)
		}
	}
}

func TestRenderHostConfigRejectsInjectedDirective(t *testing.T) {
	spec := sampleHostConfigSpec()
	spec.Nodes[0].Hostname = "10.0.0.1\n  ProxyCommand /bin/sh -c evil"

	if rendered, err := RenderHostConfig(spec); err == nil {
		t.Fatalf("RenderHostConfig with an injected directive returned (%q, nil); a non-nil error MUST be returned", rendered)
	}
}

// An out-of-band edit MUST be observable through the same primitive which Read inside the
// provider uses, because a manual change by the practitioner to HostName or the strict host
// key policy needs this visibility to reconcile.
func TestRenderHostConfigDetectsOutOfBandEdit(t *testing.T) {
	home := t.TempDir()
	spec := sampleHostConfigSpec()
	path, err := WriteHostConfig(home, "cluster", spec)
	if err != nil {
		t.Fatalf("WriteHostConfig: %v", err)
	}

	if err := os.WriteFile(path, []byte("Host node-0\n  HostName 192.168.1.1\n"), 0o600); err != nil {
		t.Fatalf("simulate out-of-band edit: %v", err)
	}

	rendered, err := RenderHostConfig(spec)
	if err != nil {
		t.Fatalf("RenderHostConfig: %v", err)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read edited config: %v", err)
	}
	if rendered == string(current) {
		t.Errorf("rendered content matches the edited file; the edit MUST be observable as drift")
	}
}
