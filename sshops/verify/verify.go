// Package verify performs strict public-key SSH connection tests against every host
// declared in the ssh_* configuration files a Terraform apply already wrote.
package verify

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/fsops"
	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/logging"
)

var hostLineRe = regexp.MustCompile(`^Host\s+(\S+)`)
var knownHostsLineRe = regexp.MustCompile(`UserKnownHostsFile\s+(\S+)`)

// VerifyConnectivity performs strict public-key SSH connection tests against hosts in home/.ssh/ssh_*.
func VerifyConnectivity(home string, out logging.Logger) error {
	sshDir := filepath.Join(home, ".ssh")
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return fmt.Errorf("sshops: read %s: %w", sshDir, err)
	}

	var configFiles []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "ssh_") {
			configFiles = append(configFiles, filepath.Join(sshDir, e.Name()))
		}
	}
	if len(configFiles) == 0 {
		return fmt.Errorf("sshops: no IaC SSH config files found matching %s/ssh_*", sshDir)
	}

	allPassed := true
	for _, configFile := range configFiles {
		out.PrintDivider("")
		out.Print(logging.Info, "Verifying configuration: "+filepath.Base(configFile))

		data, err := os.ReadFile(configFile)
		if err != nil {
			return fmt.Errorf("sshops: read %s: %w", configFile, err)
		}

		knownHostsFile := ""
		var hosts []string
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			line := scanner.Text()
			if m := knownHostsLineRe.FindStringSubmatch(line); m != nil && knownHostsFile == "" {
				knownHostsFile = fsops.ExpandTildePath(home, m[1])
			}
			if m := hostLineRe.FindStringSubmatch(line); m != nil {
				hosts = append(hosts, m[1])
			}
		}
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("sshops: scan %s: %w", configFile, err)
		}

		if knownHostsFile == "" {
			out.Print(logging.Error, "No UserKnownHostsFile directive found in "+configFile)
			allPassed = false
			continue
		}
		if _, err := os.Stat(knownHostsFile); err != nil {
			out.Print(logging.Error, "Known hosts file not found at "+knownHostsFile)
			out.Print(logging.Info, "Please ensure the corresponding Terraform layer has been applied successfully.")
			allPassed = false
			continue
		}
		if len(hosts) == 0 {
			out.Print(logging.Warn, "No hosts found in "+configFile)
			continue
		}

		for _, host := range hosts {
			out.Print(logging.Task, "Verifying connection to host: "+host+"...")
			cmd := exec.Command("ssh", "-n",
				"-F", configFile,
				"-o", "ConnectTimeout=5",
				"-o", "BatchMode=yes",
				"-o", "PasswordAuthentication=no",
				"-o", "StrictHostKeyChecking=yes",
				"-o", "UserKnownHostsFile="+knownHostsFile,
				host, "true")
			if err := cmd.Run(); err != nil {
				out.Print(logging.Error, "Could not connect to "+host+" using strict key-based authentication.")
				allPassed = false
				continue
			}
			out.Print(logging.OK, "Connected to "+host+" via public key.")
		}
	}

	out.PrintDivider("")
	if !allPassed {
		return fmt.Errorf("sshops: one or more SSH verification checks failed")
	}
	out.Print(logging.OK, "All SSH verifications completed successfully.")
	return nil
}
