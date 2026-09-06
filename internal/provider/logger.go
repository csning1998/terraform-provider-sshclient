package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-log/tflog"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops"
)

// tfLogger implements sshops.Logger, routing sshops.Warn and sshops.Error severities to
// tflog.Warn and every other severity to tflog.Info. Log output remains exclusive to the
// TF_LOG stream since practitioner-facing diagnostics are managed independently by calling resources.
type tfLogger struct {
	ctx context.Context
}

func (l tfLogger) Print(level sshops.Level, msg string) {
	if level == sshops.Warn || level == sshops.Error {
		tflog.Warn(l.ctx, msg)
		return
	}
	tflog.Info(l.ctx, msg)
}

func (l tfLogger) PrintDivider(string) {}
