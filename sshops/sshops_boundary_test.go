package sshops

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func discardLogger() StreamLogger {
	return StreamLogger{Out: io.Discard, ErrOut: io.Discard}
}

// A newline inside any rendered field injects arbitrary directives into ssh_config, in which
// a ProxyCommand entry reaches command execution on the operator's own machine, and ssh_config
// does not define any mechanism for neutralizing an embedded newline. Every field MUST be rejected
// outright.
func TestWriteHostConfigRejectsNewlineInEveryField(t *testing.T) {
	injection := "10.0.0.1\n  ProxyCommand /bin/sh -c curl-attacker"
	cases := map[string]HostConfigSpec{
		"alias":            {Nodes: []HostConfigNode{{Alias: injection, Hostname: "10.0.0.1", User: "operator"}}},
		"hostname":         {Nodes: []HostConfigNode{{Alias: "ok", Hostname: injection, User: "operator"}}},
		"user":             {Nodes: []HostConfigNode{{Alias: "ok", Hostname: "10.0.0.1", User: injection}}},
		"identity_file":    {Nodes: []HostConfigNode{{Alias: "ok", Hostname: "10.0.0.1", User: "operator"}}, IdentityFile: injection},
		"known_hosts_file": {Nodes: []HostConfigNode{{Alias: "ok", Hostname: "10.0.0.1", User: "operator"}}, KnownHostsFile: injection},
	}

	for field, spec := range cases {
		t.Run(field, func(t *testing.T) {
			home := t.TempDir()
			path, err := WriteHostConfig(home, "myconfig", spec)
			if err == nil {
				t.Fatalf("WriteHostConfig with a newline in %s returned (%q, nil); a non-nil error MUST be returned", field, path)
			}
			if _, statErr := os.Stat(filepath.Join(home, ".ssh", "ssh_myconfig")); !os.IsNotExist(statErr) {
				t.Errorf("rejected spec still produced a config file, stat err = %v", statErr)
			}
		})
	}
}

// A carriage return terminates a directive for OpenSSH just as a newline does, opening the
// same injection path as TestWriteHostConfigRejectsNewlineInEveryField.
func TestWriteHostConfigRejectsCarriageReturnInField(t *testing.T) {
	home := t.TempDir()
	spec := HostConfigSpec{Nodes: []HostConfigNode{{Alias: "ok", Hostname: "10.0.0.1\r  ProxyCommand evil", User: "operator"}}}

	if path, err := WriteHostConfig(home, "myconfig", spec); err == nil {
		t.Fatalf("WriteHostConfig with a carriage return returned (%q, nil); a non-nil error MUST be returned", path)
	}
}

// configName reaches filepath.Join unvalidated. A traversal sequence therefore escapes ~/.ssh
// and overwrites an arbitrary file which the operator can write.
func TestWriteHostConfigRejectsTraversalInConfigName(t *testing.T) {
	for _, configName := range []string{"../escaped", "../../escaped", "sub/escaped", "..", ""} {
		t.Run(configName, func(t *testing.T) {
			home := t.TempDir()
			if path, err := WriteHostConfig(home, configName, HostConfigSpec{
				Nodes: []HostConfigNode{{Alias: "ok", Hostname: "10.0.0.1", User: "operator"}},
			}); err == nil {
				t.Fatalf("WriteHostConfig(configName=%q) returned (%q, nil); a non-nil error MUST be returned", configName, path)
			}
		})
	}
}

// Validation MUST precede the scan. Asserting only that an error surfaces would pass while
// the scan itself fails for an unrelated reason, hiding the traversal defect from a later
// reader.
func TestScanKnownHostsRejectsTraversalInConfigName(t *testing.T) {
	for _, configName := range []string{"../escaped", "sub/escaped", ""} {
		t.Run(configName, func(t *testing.T) {
			home := t.TempDir()
			addr := startHostKeyServer(t, newEd25519Signer(t))

			err := ScanKnownHosts(context.Background(), home, configName, false, []string{addr}, discardLogger())
			if err == nil {
				t.Fatalf("ScanKnownHosts(configName=%q) returned a nil error; a non-nil error MUST be returned", configName)
			}
			if !strings.Contains(err.Error(), "config name") {
				t.Errorf("error returned %q; a config name validation error MUST be raised before scanning", err.Error())
			}
			assertNoFilesUnder(t, home)
		})
	}
}

func assertNoFilesUnder(t *testing.T, home string) {
	t.Helper()
	err := filepath.WalkDir(home, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			t.Errorf("rejected call wrote %q; nothing MUST be written", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", home, err)
	}
}

func TestGenerateKeyRejectsTraversalInKeyName(t *testing.T) {
	for _, keyName := range []string{"../escaped", "sub/escaped", ""} {
		t.Run(keyName, func(t *testing.T) {
			home := t.TempDir()
			if path, err := GenerateKey(home, keyName, "ed25519", false, discardLogger()); err == nil {
				t.Fatalf("GenerateKey(keyName=%q) returned (%q, nil); a non-nil error MUST be returned", keyName, path)
			}
		})
	}
}

// GenerateKey writes a private key and a public key as two separate operations. A failure
// between the two writes MUST NOT leave the key pair partial. The resulting
// delete-and-regenerate cycle would install an untrusted key in the remote.
func TestGenerateKeyLeavesNoPartialPairWhenPublicKeyWriteFails(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// A directory occupying the public key path forces the second write to fail.
	if err := os.Mkdir(filepath.Join(sshDir, "id_test.pub"), 0o700); err != nil {
		t.Fatalf("mkdir public key placeholder: %v", err)
	}

	if _, err := GenerateKey(home, "id_test", "ed25519", false, discardLogger()); err == nil {
		t.Fatalf("GenerateKey with an unwritable public key path returned a nil error; a non-nil error MUST be returned")
	}
	if _, err := os.Stat(filepath.Join(sshDir, "id_test")); err == nil {
		t.Errorf("private key survived a failed public key write; no partial pair MUST be retained")
	}
}

// An operator whose ~/.ssh/config is a symlink into a dotfiles repository MUST keep that
// symlink. An atomic replace which renames over the link silently detaches the file.
func TestAddSSHIncludeDirectivePreservesSymlinkedConfig(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(home, "dotfiles_ssh_config")
	if err := os.WriteFile(target, []byte(practitionerConfig), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	configFile := filepath.Join(sshDir, "config")
	if err := os.Symlink(target, configFile); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed"); err != nil {
		t.Fatalf("AddSSHIncludeDirective: %v", err)
	}

	info, err := os.Lstat(configFile)
	if err != nil {
		t.Fatalf("lstat config: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("~/.ssh/config is no longer a symlink; the operator's link MUST be retained")
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read symlink target: %v", err)
	}
	if !strings.Contains(string(data), "Include /tmp/ssh_managed") {
		t.Errorf("symlink target contains %q; the Include directive MUST be written through the link", string(data))
	}
}

// OpenSSH terminates a directive at CRLF. A config saved by a Windows editor therefore carries
// "Include <path>\r", which exact string comparison never matches, producing a duplicate on
// add and a permanent leak on remove.
func TestSSHIncludeDirectiveHandlesCRLFTerminatedLines(t *testing.T) {
	includePath := "/tmp/ssh_managed"
	seed := "Include " + includePath + "\r\nHost manual\r\n  HostName 10.0.0.9\r\n"

	t.Run("has", func(t *testing.T) {
		home := seedRawConfig(t, seed)
		present, err := HasSSHIncludeDirective(home, includePath)
		if err != nil {
			t.Fatalf("HasSSHIncludeDirective: %v", err)
		}
		if !present {
			t.Errorf("HasSSHIncludeDirective on a CRLF config returned false; true MUST be returned")
		}
	})

	t.Run("add", func(t *testing.T) {
		home := seedRawConfig(t, seed)
		if err := AddSSHIncludeDirective(home, includePath); err != nil {
			t.Fatalf("AddSSHIncludeDirective: %v", err)
		}
		data := readConfig(t, home)
		if strings.Count(data, "Include "+includePath) != 1 {
			t.Errorf("config contains %q; the existing CRLF directive MUST be recognised rather than duplicated", data)
		}
	})

	t.Run("remove", func(t *testing.T) {
		home := seedRawConfig(t, seed)
		if err := RemoveSSHIncludeDirective(home, includePath); err != nil {
			t.Fatalf("RemoveSSHIncludeDirective: %v", err)
		}
		data := readConfig(t, home)
		if strings.Contains(data, "Include "+includePath) {
			t.Errorf("config contains %q; the CRLF-terminated directive MUST be removed", data)
		}
	})
}

// A removal which matches nothing MUST leave the operator's file byte for byte identical,
// including the absence of a trailing newline.
func TestRemoveSSHIncludeDirectiveNoMatchIsByteIdentical(t *testing.T) {
	seed := "Host manual\n  HostName 10.0.0.9"
	home := seedRawConfig(t, seed)

	if err := RemoveSSHIncludeDirective(home, "/tmp/never_present"); err != nil {
		t.Fatalf("RemoveSSHIncludeDirective: %v", err)
	}

	if data := readConfig(t, home); data != seed {
		t.Errorf("config contains %q; it MUST remain byte identical to %q", data, seed)
	}
}

func TestAddSSHIncludeDirectiveRejectsNewlineInIncludePath(t *testing.T) {
	home := t.TempDir()
	if err := AddSSHIncludeDirective(home, "/tmp/ssh_managed\n  ProxyCommand evil"); err == nil {
		t.Fatalf("AddSSHIncludeDirective with a newline in the path returned a nil error; a non-nil error MUST be returned")
	}
}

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
