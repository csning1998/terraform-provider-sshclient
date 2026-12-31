package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-log/tflog"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops"
)

// tfLogger writes exclusively to TF_LOG because calling resources emit practitioner diagnostics separately.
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
