//go:build windows

package fsops

import (
	"fmt"
	"os"
)

// Windows does not provide a standard library equivalent to flock. A silent no-op would leave
// the in-process mutex inside WithConfigLock as the only protection on Windows. Two separate
// terraform processes would therefore corrupt ~/.ssh/config with no diagnostic at all.
func lockFile(dir *os.File) error {
	return fmt.Errorf("sshops: cross-process locking of %s is not supported on windows", dir.Name())
}

func unlockFile(dir *os.File) error {
	return fmt.Errorf("sshops: cross-process locking of %s is not supported on windows", dir.Name())
}
