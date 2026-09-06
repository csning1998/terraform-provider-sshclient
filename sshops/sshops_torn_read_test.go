package sshops

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// A reader observing a file mid-write, absent atomic replacement, sees either nothing, a
// partial prefix, or a mix of two versions. These assertions confirm atomicWriteFile itself
// prevents a torn read for the writers below, none of which share the serialisation which withConfigLock provides.

// A concurrent reader never observes a torn read of known_hosts_<name> written by
// ScanKnownHosts within one process.
func TestScanKnownHostsWritesNeverTornUnderConcurrentRewrite(t *testing.T) {
	home := t.TempDir()
	addr := startHostKeyServer(t, newEd25519Signer(t))
	if err := ScanKnownHosts(context.Background(), home, "myconfig", false, []string{addr}, discardLogger()); err != nil {
		t.Fatalf("seed ScanKnownHosts: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			_ = ScanKnownHosts(context.Background(), home, "myconfig", false, []string{addr}, discardLogger())
		}
	}()

	readErr := pollForTornRead(ctx, home, "known_hosts_myconfig", assertCompleteKnownHostsLine)
	wg.Wait()
	if readErr != nil {
		t.Fatalf("%v", readErr)
	}
}

// A concurrent reader never observes a torn read of ssh_<config_name> written by
// WriteHostConfig within one process either.
func TestWriteHostConfigWritesNeverTornUnderConcurrentRewrite(t *testing.T) {
	home := t.TempDir()
	spec := HostConfigSpec{Nodes: nodesFixture(), IdentityFile: "/key", KnownHostsFile: "/known"}
	if _, err := WriteHostConfig(home, "cluster", spec); err != nil {
		t.Fatalf("seed WriteHostConfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			_, _ = WriteHostConfig(home, "cluster", spec)
		}
	}()

	readErr := pollForTornRead(ctx, home, "ssh_cluster", assertCompleteHostConfigBlock)
	wg.Wait()
	if readErr != nil {
		t.Fatalf("%v", readErr)
	}
}

// A concurrent reader never observes a torn read of the private key file written by
// GenerateKey within one process. TestGenerateKeyConcurrentSameNameYieldsMatchingPair reuses
// this interleaving to confirm concurrent GenerateKey calls never produce a mismatched keypair.
func TestGenerateKeyWritesNeverTornUnderConcurrentRewrite(t *testing.T) {
	home := t.TempDir()
	if _, err := GenerateKey(home, "id_test", "ed25519", false, discardLogger()); err != nil {
		t.Fatalf("seed GenerateKey: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			_, _ = GenerateKey(home, "id_test", "ed25519", true, discardLogger())
		}
	}()

	readErr := pollForTornRead(ctx, home, "id_test", assertCompleteOpenSSHPrivateKey)
	wg.Wait()
	if readErr != nil {
		t.Fatalf("%v", readErr)
	}
}

// pollForTornRead reads path under home/.ssh continuously until ctx expires, applying assert
// to every successful read. ENOENT is expected only before the first write lands. Atomic
// replacement never unlinks the target, making an absent-after-present transition a failure.
func pollForTornRead(ctx context.Context, home, name string, assert func(data []byte) error) error {
	sshDir := home + "/.ssh"
	seenPresent := false
	for ctx.Err() == nil {
		data, err := os.ReadFile(sshDir + "/" + name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if seenPresent {
					return errFileDisappearedAfterPresent(name)
				}
				continue
			}
			return err
		}
		seenPresent = true
		if err := assert(data); err != nil {
			return err
		}
	}
	return nil
}

func errFileDisappearedAfterPresent(name string) error {
	return errors.New(name + " disappeared after being observed present; atomic replacement MUST NOT unlink the target")
}

func assertCompleteKnownHostsLine(data []byte) error {
	s := string(data)
	if !strings.HasSuffix(s, "\n") {
		return errors.New("known_hosts read mid-write, missing its trailing newline: " + s)
	}
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) != 3 {
		return errors.New("known_hosts read mid-write, wrong field count: " + s)
	}
	return nil
}

func assertCompleteHostConfigBlock(data []byte) error {
	s := string(data)
	if !strings.Contains(s, "Host node-0") || !strings.HasSuffix(s, "\n\n") {
		return errors.New("ssh_cluster read mid-write, incomplete block: " + s)
	}
	return nil
}

func assertCompleteOpenSSHPrivateKey(data []byte) error {
	s := string(data)
	if !strings.HasPrefix(s, "-----BEGIN OPENSSH PRIVATE KEY-----") || !strings.HasSuffix(s, "-----END OPENSSH PRIVATE KEY-----\n") {
		return errors.New("private key read mid-write, missing PEM delimiters: " + s)
	}
	return nil
}
