//go:build !windows

package fsops

import (
	"os"
	"syscall"
)

func lockFile(dir *os.File) error {
	return syscall.Flock(int(dir.Fd()), syscall.LOCK_EX)
}

func unlockFile(dir *os.File) error {
	return syscall.Flock(int(dir.Fd()), syscall.LOCK_UN)
}
