package sshops

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// validateName rejects an empty name, a path separator, and a "." or ".." segment, the
// characters which let a caller-supplied name escape home/.ssh through filepath.Join.
func validateName(kind, name string) error {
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

// validateNoLineBreak rejects a newline or carriage return, the characters through which a
// value rendered into ssh_config injects a directive of its own.
func validateNoLineBreak(kind, value string) error {
	if strings.ContainsAny(value, "\n\r") {
		return fmt.Errorf("sshops: %s must not contain a newline or carriage return", kind)
	}
	return nil
}

// validateHome rejects an empty home directory. os.UserHomeDir() returns "" with a nil error
// when $HOME is itself the empty string, silently resolving filepath.Join("", ".ssh") to the
// relative path ".ssh" in the working directory of the caller instead of failing.
func validateHome(home string) error {
	if home == "" {
		return fmt.Errorf("sshops: home directory must not be empty")
	}
	return nil
}

// splitConfigLines splits content on "\n", each chunk retaining its own original terminator
// ("\n" or "\r\n") verbatim, except a possible final chunk with no trailing newline. A subset
// of the chunks concatenated unmodified reproduces the original bytes of those lines exactly.
func splitConfigLines(content string) []string {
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

// Symlinks at managed paths (e.g. ~/.ssh/config) must resolve within the home
// directory to support dotfiles checked out elsewhere under ~.
func confineToHome(home, target string) error {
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

// refCountedMutex pairs a mutex with a count of current holders, letting lockForPath remove
// the map entry once the count returns to zero.
type refCountedMutex struct {
	mu   sync.Mutex
	refs int
}

// pathLocks serializes concurrent writers targeting one file path within this process.
// pathLocksMu guards the membership of pathLocks and the refs field of every refCountedMutex
// as one unit, keeping a reference always counted before its entry could be deleted.
var pathLocks sync.Map
var pathLocksMu sync.Mutex

func lockForPath(path string) func() {
	pathLocksMu.Lock()
	var entry *refCountedMutex
	if v, ok := pathLocks.Load(path); ok {
		entry = v.(*refCountedMutex)
	} else {
		entry = &refCountedMutex{}
		pathLocks.Store(path, entry)
	}
	entry.refs++
	pathLocksMu.Unlock()

	entry.mu.Lock()

	return func() {
		entry.mu.Unlock()
		pathLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 {
			pathLocks.Delete(path)
		}
		pathLocksMu.Unlock()
	}
}

// atomicWriteFile replaces path with data through a temporary file and os.Rename. A reader
// never observes a partially written file. A symlink at path is written through to its
// destination, confined to the home directory. See confineToHome for the limits of that confinement.
func atomicWriteFile(home, path string, data []byte, defaultMode os.FileMode) error {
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

	if err := confineToHome(home, target); err != nil {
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

// configMu serializes home/.ssh/config access across goroutines within this process. lockFile
// additionally serializes access across separate terraform processes sharing the same home
// directory.
var configMu sync.Mutex

// withConfigLock runs fn while holding exclusive access to home/.ssh/config, covering both
// the parallel resource graph walk inside one Terraform apply and a second terraform process
// applying a different layer against the same home directory.
func withConfigLock(home string, fn func() error) error {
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
