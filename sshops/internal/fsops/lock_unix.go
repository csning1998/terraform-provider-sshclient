//go:build !windows

package fsops

import (
	"os"
	"syscall"
)

// lockFile blocks until the descriptor of dir is locked exclusively, synchronizing writers across
// separate terraform processes operating on the same home/.ssh directory.
func lockFile(dir *os.File) error {
	return syscall.Flock(int(dir.Fd()), syscall.LOCK_EX)
}

func unlockFile(dir *os.File) error {
	return syscall.Flock(int(dir.Fd()), syscall.LOCK_UN)
}
