package include

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/testutil"
)

func seedRawConfig(t *testing.T, content string) string {
	t.Helper()
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return home
}

func readConfig(t *testing.T, home string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	return string(data)
}

func includeLines(t *testing.T, home string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	present := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" {
			present[line] = true
		}
	}
	return present
}

func seedPractitionerConfig(t *testing.T, home string, mode os.FileMode) string {
	t.Helper()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	configFile := filepath.Join(sshDir, "config")
	if err := os.WriteFile(configFile, []byte(testutil.PractitionerConfig), mode); err != nil {
		t.Fatalf("write practitioner config: %v", err)
	}
	if err := os.Chmod(configFile, mode); err != nil {
		t.Fatalf("chmod practitioner config: %v", err)
	}
	return configFile
}

func assertPractitionerContentIntact(t *testing.T, configFile string) {
	t.Helper()
	data, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(string(data), testutil.PractitionerConfig) {
		t.Errorf("config contains %q; the block written by the practitioner MUST be retained verbatim, want %q", string(data), testutil.PractitionerConfig)
	}
}
