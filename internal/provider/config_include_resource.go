package provider

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops"
)

var _ resource.Resource = &ConfigIncludeResource{}

func NewConfigIncludeResource() resource.Resource { return &ConfigIncludeResource{} }

type ConfigIncludeResource struct{}

type configIncludeModel struct {
	IncludePath types.String `tfsdk:"include_path"`
	ConfigPath  types.String `tfsdk:"config_path"`
}

func (r *ConfigIncludeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_config_include"
}

func (r *ConfigIncludeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages a single 'Include <include_path>' directive prepended to ~/.ssh/config.",
		Attributes: map[string]schema.Attribute{
			"include_path": schema.StringAttribute{
				Required:    true,
				Description: "Path or glob passed to the Include directive, for example /etc/ssh/conf.d/*.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"config_path": schema.StringAttribute{
				Computed:    true,
				Description: "Absolute path of the managed ~/.ssh/config file.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *ConfigIncludeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data configIncludeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	home, err := os.UserHomeDir()
	if err != nil {
		resp.Diagnostics.AddError("sshclient_config_include: resolve home directory", err.Error())
		return
	}
	if err := sshops.AddSSHIncludeDirective(home, data.IncludePath.ValueString()); err != nil {
		resp.Diagnostics.AddError("sshclient_config_include: add directive", err.Error())
		return
	}
	data.ConfigPath = types.StringValue(filepath.Join(home, ".ssh", "config"))
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Updating is unreachable in practice because include_path declares RequiresReplace as the
// only non-computed attribute, causing the framework to always destroy and recreate instead.
func (r *ConfigIncludeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data configIncludeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *ConfigIncludeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data configIncludeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	home, err := os.UserHomeDir()
	if err != nil {
		resp.Diagnostics.AddError("sshclient_config_include: resolve home directory", err.Error())
		return
	}
	present, err := sshops.HasSSHIncludeDirective(home, data.IncludePath.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("sshclient_config_include: read", err.Error())
		return
	}
	if !present {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// A null, empty, or newline-containing include_path was never written by Create. Delete treats
// include_path as nothing to remove, because returning an error would leave the row
// permanently undeletable: the same include_path also fails validation inside RemoveSSHIncludeDirective.
func (r *ConfigIncludeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data configIncludeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	includePath := data.IncludePath.ValueString()
	if includePath == "" || strings.ContainsAny(includePath, "\n\r") {
		return
	}

	home, err := os.UserHomeDir()
	if err != nil {
		resp.Diagnostics.AddError("sshclient_config_include: resolve home directory", err.Error())
		return
	}
	if err := sshops.RemoveSSHIncludeDirective(home, includePath); err != nil {
		resp.Diagnostics.AddError("sshclient_config_include: remove directive", err.Error())
	}
}
