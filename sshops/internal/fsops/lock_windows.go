//go:build windows

package fsops

import (
	"fmt"
	"os"
)

// lockFile returns an error because the Go standard library lacks a Windows equivalent to flock.
func lockFile(dir *os.File) error {
	return fmt.Errorf("sshops: cross-process locking of %s is not supported on windows", dir.Name())
}

func unlockFile(dir *os.File) error {
	return fmt.Errorf("sshops: cross-process locking of %s is not supported on windows", dir.Name())
}
