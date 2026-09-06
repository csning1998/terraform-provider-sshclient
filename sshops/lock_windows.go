//go:build windows

package sshops

import (
	"fmt"
	"os"
)

// Windows does not provide a standard library equivalent to flock. A silent no-op would leave
// the in-process mutex inside withConfigLock as the only protection on Windows, letting two
// separate terraform processes corrupt ~/.ssh/config with no diagnostic at all.
func lockFile(dir *os.File) error {
	return fmt.Errorf("sshops: cross-process locking of %s is not supported on windows", dir.Name())
}

func unlockFile(dir *os.File) error {
	return fmt.Errorf("sshops: cross-process locking of %s is not supported on windows", dir.Name())
}
