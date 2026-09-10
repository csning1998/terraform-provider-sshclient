// Package provider implements the sshclient Terraform provider which manages
// local SSH client state including known_hosts records, identity keypairs,
// and ssh_config directives for provisioned hosts.
package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

var _ provider.Provider = &SSHClientProvider{}

// New instantiates a provider factory function compatible with providerserver.Serve.
func New() func() provider.Provider {
	return func() provider.Provider {
		return &SSHClientProvider{}
	}
}

type SSHClientProvider struct{}

func (p *SSHClientProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "sshclient"
}

func (p *SSHClientProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages local SSH client state (known_hosts entries, ssh_config Include directives) for freshly provisioned hosts.",
	}
}

func (p *SSHClientProvider) Configure(_ context.Context, _ provider.ConfigureRequest, _ *provider.ConfigureResponse) {
}

func (p *SSHClientProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewKnownHostResource,
		NewConfigIncludeResource,
		NewIdentityKeyResource,
		NewHostConfigResource,
		NewReachabilityResource,
	}
}

func (p *SSHClientProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return nil
}
