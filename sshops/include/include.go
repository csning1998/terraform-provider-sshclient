// Package include manages the single "Include <path>" directive at the top of
// home/.ssh/config.
package include

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/fsops"
)

// AddSSHIncludeDirective prepends the Include directive to home/.ssh/config if not already present.
func AddSSHIncludeDirective(home, includePath string) error {
	if err := fsops.ValidateHome(home); err != nil {
		return err
	}
	if includePath == "" {
		return fmt.Errorf("sshops: no config path provided")
	}
	if err := fsops.ValidateNoLineBreak("include path", includePath); err != nil {
		return err
	}

	return fsops.WithConfigLock(home, func() error {
		configFile := filepath.Join(home, ".ssh", "config")
		includeLine := "Include " + includePath

		existing, err := os.ReadFile(configFile)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("sshops: read %s: %w", configFile, err)
		}

		if hasIncludeLine(string(existing), includeLine) {
			return nil
		}

		newContent := includeLine + "\n" + string(existing)
		if err := fsops.AtomicWriteFile(home, configFile, []byte(newContent), 0o600); err != nil {
			return err
		}
		return nil
	})
}

// RemoveSSHIncludeDirective deletes matching Include directives from home/.ssh/config. A file
// with no matching line remains untouched. An emptied file remains in place, because tooling
// outside this package may have created the file.
func RemoveSSHIncludeDirective(home, includePath string) error {
	if err := fsops.ValidateHome(home); err != nil {
		return err
	}
	if includePath == "" {
		return fmt.Errorf("sshops: no config path provided")
	}
	if err := fsops.ValidateNoLineBreak("include path", includePath); err != nil {
		return err
	}

	return fsops.WithConfigLock(home, func() error {
		configFile := filepath.Join(home, ".ssh", "config")
		includeLine := "Include " + includePath

		data, err := os.ReadFile(configFile)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("sshops: read %s: %w", configFile, err)
		}

		// Each kept chunk retains its own original terminator verbatim (refer to
		// fsops.SplitConfigLines). The original terminator of a removed line disappears along
		// with the line. No dangling separator remains on whichever line now ends the file.
		var kept []string
		removed := false
		for _, chunk := range fsops.SplitConfigLines(string(data)) {
			line := strings.TrimSuffix(strings.TrimSuffix(chunk, "\n"), "\r")
			if line == includeLine {
				removed = true
				continue
			}
			kept = append(kept, chunk)
		}
		if !removed {
			return nil
		}

		content := strings.Join(kept, "")
		if err := fsops.AtomicWriteFile(home, configFile, []byte(content), 0o600); err != nil {
			return err
		}
		return nil
	})
}

// HasSSHIncludeDirective reports whether home/.ssh/config already contains the exact
// "Include <includePath>" line. A missing config file reports false instead of an error.
func HasSSHIncludeDirective(home, includePath string) (bool, error) {
	configFile := filepath.Join(home, ".ssh", "config")
	data, err := os.ReadFile(configFile)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("sshops: read %s: %w", configFile, err)
	}
	return hasIncludeLine(string(data), "Include "+includePath), nil
}

func hasIncludeLine(content, includeLine string) bool {
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSuffix(line, "\r") == includeLine {
			return true
		}
	}
	return false
}
