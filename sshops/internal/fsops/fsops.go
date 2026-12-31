// Package fsops exports shared filesystem and validation primitives for internal sshops subpackages.
package fsops

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ValidateName rejects empty names, separators, and relative segments to prevent escaping home/.ssh via filepath.Join.
func ValidateName(kind, name string) error {
	if name == "" {
		return fmt.Errorf("sshops: %s must not be empty", kind)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("sshops: %s %q must not be a relative path segment", kind, name)
	}
	if strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("sshops: %s %q must not contain a path separator", kind, name)
	}
	return nil
}

// ValidateNoLineBreak rejects newline and carriage return characters to prevent ssh_config directive injection.
func ValidateNoLineBreak(kind, value string) error {
	if strings.ContainsAny(value, "\n\r") {
		return fmt.Errorf("sshops: %s must not contain a newline or carriage return", kind)
	}
	return nil
}

// ValidateHome rejects an empty home because os.UserHomeDir returns "" with a nil error when $HOME is empty.
func ValidateHome(home string) error {
	if home == "" {
		return fmt.Errorf("sshops: home directory must not be empty")
	}
	return nil
}

func ExpandTildePath(home, path string) string {
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return path
}

// SplitConfigLines preserves each line terminator verbatim to allow untouched lines to round trip byte for byte.
func SplitConfigLines(content string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(content); i++ {
		if content[i] == '\n' {
			lines = append(lines, content[start:i+1])
			start = i + 1
		}
	}
	if start < len(content) {
		lines = append(lines, content[start:])
	}
	return lines
}

// ConfineToHome restricts symlink targets to home to support dotfiles checked out under the home directory.
func ConfineToHome(home, target string) error {
	absHome, err := filepath.Abs(home)
	if err != nil {
		return fmt.Errorf("sshops: resolve home directory %s: %w", home, err)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("sshops: resolve %s: %w", target, err)
	}
	if absTarget != absHome && !strings.HasPrefix(absTarget, absHome+string(filepath.Separator)) {
		return fmt.Errorf("sshops: %s escapes the home directory", target)
	}
	return nil
}

type refCountedMutex struct {
	mu   sync.Mutex
	refs int
}

// PathLocks serializes per path writes within one process, with pathLocksMu guarding membership and reference counts atomically.
var PathLocks sync.Map
var pathLocksMu sync.Mutex

func LockForPath(path string) func() {
	pathLocksMu.Lock()
	var entry *refCountedMutex
	if v, ok := PathLocks.Load(path); ok {
		entry = v.(*refCountedMutex)
	} else {
		entry = &refCountedMutex{}
		PathLocks.Store(path, entry)
	}
	entry.refs++
	pathLocksMu.Unlock()

	entry.mu.Lock()

	return func() {
		entry.mu.Unlock()
		pathLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 {
			PathLocks.Delete(path)
		}
		pathLocksMu.Unlock()
	}
}

// AtomicWriteFile replaces path via rename and writes through symlinks confined to home.
func AtomicWriteFile(home, path string, data []byte, defaultMode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("sshops: mkdir %s: %w", dir, err)
	}

	target := path
	mode := defaultMode
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			resolved, evalErr := filepath.EvalSymlinks(path)
			if evalErr != nil {
				return fmt.Errorf("sshops: resolve symlink %s: %w", path, evalErr)
			}
			target = resolved
		}
		targetInfo, statErr := os.Stat(target)
		if statErr != nil {
			return fmt.Errorf("sshops: stat %s: %w", target, statErr)
		}
		if targetInfo.Mode().Perm()&0o200 == 0 {
			return fmt.Errorf("sshops: %s is not writable", target)
		}
		mode = targetInfo.Mode().Perm()
	}

	if err := ConfineToHome(home, target); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(target), ".sshclient-tmp-*")
	if err != nil {
		return fmt.Errorf("sshops: create temp file in %s: %w", filepath.Dir(target), err)
	}
	tmpPath := tmp.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sshops: write %s: %w", tmpPath, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sshops: chmod %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("sshops: close %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("sshops: rename %s to %s: %w", tmpPath, target, err)
	}
	removeTmp = false
	return nil
}

var configMu sync.Mutex

// WithConfigLock serializes home/.ssh/config access across both goroutines and separate Terraform processes.
func WithConfigLock(home string, fn func() error) error {
	configMu.Lock()
	defer configMu.Unlock()

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return fmt.Errorf("sshops: mkdir %s: %w", sshDir, err)
	}
	dir, err := os.Open(sshDir)
	if err != nil {
		return fmt.Errorf("sshops: open %s: %w", sshDir, err)
	}
	defer func() { _ = dir.Close() }()

	if err := lockFile(dir); err != nil {
		return fmt.Errorf("sshops: lock %s: %w", sshDir, err)
	}
	defer func() { _ = unlockFile(dir) }()

	return fn()
}
