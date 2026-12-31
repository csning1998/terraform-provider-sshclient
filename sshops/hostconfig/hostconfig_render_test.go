package hostconfig

import (
	"os"
	"testing"
)

func sampleHostConfigSpec() Spec {
	return Spec{
		Nodes: []Node{
			{Alias: "node-0", Hostname: "10.0.0.1", User: "operator"},
			{Alias: "node-1", Hostname: "10.0.0.2", User: "operator"},
		},
		IdentityFile:           "/home/operator/.ssh/id_ed25519_cluster",
		KnownHostsFile:         "/home/operator/.ssh/known_hosts_cluster",
		StrictHostKeyChecking:  true,
		PasswordAuthentication: false,
	}
}

func TestRenderHostConfigMatchesWriteHostConfigOutput(t *testing.T) {
	home := t.TempDir()
	spec := sampleHostConfigSpec()

	path, err := Write(home, "cluster", spec)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read written config: %v", err)
	}

	rendered, err := Render(spec)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if rendered != string(written) {
		t.Errorf("Render returned %q; output MUST equal the exact bytes which Write produced %q", rendered, string(written))
	}
}

func TestRenderHostConfigIsDeterministic(t *testing.T) {
	spec := sampleHostConfigSpec()

	first, err := Render(spec)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for i := 0; i < 5; i++ {
		again, againErr := Render(spec)
		if againErr != nil {
			t.Fatalf("Render repeat %d: %v", i, againErr)
		}
		if again != first {
			t.Fatalf("Render repeat %d returned %q; output MUST equal the first rendering %q", i, again, first)
		}
	}
}

func TestRenderHostConfigRejectsInjectedDirective(t *testing.T) {
	spec := sampleHostConfigSpec()
	spec.Nodes[0].Hostname = "10.0.0.1\n  ProxyCommand /bin/sh -c evil"

	if rendered, err := Render(spec); err == nil {
		t.Fatalf("Render with an injected directive returned (%q, nil); a non-nil error MUST be returned", rendered)
	}
}

func TestRenderHostConfigDetectsOutOfBandEdit(t *testing.T) {
	home := t.TempDir()
	spec := sampleHostConfigSpec()
	path, err := Write(home, "cluster", spec)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	if err := os.WriteFile(path, []byte("Host node-0\n  HostName 192.168.1.1\n"), 0o600); err != nil {
		t.Fatalf("simulate out-of-band edit: %v", err)
	}

	rendered, err := Render(spec)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read edited config: %v", err)
	}
	if rendered == string(current) {
		t.Errorf("rendered content matches the edited file; the edit MUST be observable as drift")
	}
}
