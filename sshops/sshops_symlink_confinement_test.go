package sshops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// outsideBoundaryTarget seeds a file outside the home directory and a symlink at linkPath
// pointing at the seeded file, modelling an attacker-controlled or stale link escaping the
// confinement boundary.
func outsideBoundaryTarget(t *testing.T, home, linkPath string) (target string, original string) {
	t.Helper()
	outsideDir := filepath.Join(filepath.Dir(home), "outside-"+filepath.Base(home))
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	target = filepath.Join(outsideDir, "escaped")
	original = "pre-existing outside content\n"
	if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
		t.Fatalf("write outside target: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o700); err != nil {
		t.Fatalf("mkdir link parent: %v", err)
	}
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	return target, original
}

// A symlink at ~/.ssh/config resolving outside the home directory MUST NOT be written
// through because the provider would overwrite an arbitrary file outside the SSH
// configuration which belongs to the operator.
func TestAddSSHIncludeDirectiveRejectsSymlinkEscapingHome(t *testing.T) {
	home := t.TempDir()
	linkPath := filepath.Join(home, ".ssh", "config")
	target, original := outsideBoundaryTarget(t, home, linkPath)

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective through a symlink escaping the home directory returned a nil error; a non-nil error MUST be returned")
	}

	if got := readFileString(t, target); got != original {
		t.Errorf("outside target contains %q; content MUST remain byte identical to %q", got, original)
	}
}

// This test applies the same confinement requirement to the ssh_<config_name> target of WriteHostConfig.
func TestWriteHostConfigRejectsSymlinkEscapingHome(t *testing.T) {
	home := t.TempDir()
	linkPath := filepath.Join(home, ".ssh", "ssh_cluster")
	target, original := outsideBoundaryTarget(t, home, linkPath)

	spec := HostConfigSpec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}
	if _, err := WriteHostConfig(home, "cluster", spec); err == nil {
		t.Fatalf("WriteHostConfig through a symlink escaping the home directory returned a nil error; a non-nil error MUST be returned")
	}

	if got := readFileString(t, target); got != original {
		t.Errorf("outside target contains %q; content MUST remain byte identical to %q", got, original)
	}
}

// A symlink resolving inside the home directory MUST still be written through, restating the
// two existing guards against the confinement boundary itself. The restatement blocks a future
// confinement check from silently narrowing to ~/.ssh and breaking the dotfiles pattern which those guards protect.
func TestAddSSHIncludeDirectiveWritesThroughSymlinkInsideHome(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(home, "dotfiles_ssh_config")
	if err := os.WriteFile(target, []byte(practitionerConfig), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	linkPath := filepath.Join(sshDir, "config")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective through a symlink inside home: %v", err)
	}
	if !strings.Contains(readFileString(t, target), "Include /tmp/ssh_managed") {
		t.Errorf("symlink target was not written through")
	}
}

// A relative symlink escaping the home directory via ../ segments MUST be rejected because
// filepath.EvalSymlinks resolves the relative target before any boundary check is executed.
func TestAddSSHIncludeDirectiveRejectsRelativeSymlinkEscapingHome(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	outsideDir := filepath.Join(filepath.Dir(home), "outside-"+filepath.Base(home))
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	target := filepath.Join(outsideDir, "escaped")
	original := "pre-existing outside content\n"
	if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
		t.Fatalf("write outside target: %v", err)
	}

	rel, err := filepath.Rel(sshDir, target)
	if err != nil {
		t.Fatalf("compute relative target: %v", err)
	}
	if err := os.Symlink(rel, filepath.Join(sshDir, "config")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective through a relative symlink escaping the home directory returned a nil error; a non-nil error MUST be returned")
	}
	if got := readFileString(t, target); got != original {
		t.Errorf("outside target contains %q; content MUST remain byte identical to %q", got, original)
	}
}

// A two-hop symlink chain escaping the home directory MUST be rejected. EvalSymlinks follows
// every hop, and a confinement check examining only the first link would miss this case.
func TestAddSSHIncludeDirectiveRejectsSymlinkChainEscapingHome(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	outsideDir := filepath.Join(filepath.Dir(home), "outside-"+filepath.Base(home))
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	finalTarget := filepath.Join(outsideDir, "escaped")
	original := "pre-existing outside content\n"
	if err := os.WriteFile(finalTarget, []byte(original), 0o600); err != nil {
		t.Fatalf("write outside target: %v", err)
	}
	intermediateLink := filepath.Join(outsideDir, "intermediate")
	if err := os.Symlink(finalTarget, intermediateLink); err != nil {
		t.Fatalf("symlink intermediate: %v", err)
	}
	if err := os.Symlink(intermediateLink, filepath.Join(sshDir, "config")); err != nil {
		t.Fatalf("symlink chain head: %v", err)
	}

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err == nil {
		t.Fatalf("AddSSHIncludeDirective through a symlink chain escaping the home directory returned a nil error; a non-nil error MUST be returned")
	}
	if got := readFileString(t, finalTarget); got != original {
		t.Errorf("outside target contains %q; content MUST remain byte identical to %q", got, original)
	}
}
