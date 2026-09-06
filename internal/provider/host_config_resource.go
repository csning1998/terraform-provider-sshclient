package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops"
)

var _ resource.Resource = &HostConfigResource{}

func NewHostConfigResource() resource.Resource { return &HostConfigResource{} }

type HostConfigResource struct{}

type hostConfigNodeModel struct {
	Alias    types.String `tfsdk:"alias"`
	Hostname types.String `tfsdk:"hostname"`
	User     types.String `tfsdk:"user"`
}

type hostConfigModel struct {
	ConfigName             types.String          `tfsdk:"config_name"`
	Nodes                  []hostConfigNodeModel `tfsdk:"nodes"`
	IdentityFile           types.String          `tfsdk:"identity_file"`
	KnownHostsFile         types.String          `tfsdk:"known_hosts_file"`
	StrictHostKeyChecking  types.Bool            `tfsdk:"strict_host_key_checking"`
	PasswordAuthentication types.Bool            `tfsdk:"password_authentication"`
	ConfigPath             types.String          `tfsdk:"config_path"`
}

func (r *HostConfigResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_host_config"
}

func (r *HostConfigResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Renders one Host block per node to ~/.ssh/ssh_<config_name>, sharing one identity_file/known_hosts_file/policy across the whole cluster.",
		Attributes: map[string]schema.Attribute{
			"config_name": schema.StringAttribute{
				Required:    true,
				Description: "Suffix identifying the config file: ~/.ssh/ssh_<config_name>.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"nodes": schema.ListNestedAttribute{
				Required:    true,
				Description: "One entry per Host block.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"alias":    schema.StringAttribute{Required: true, Description: "Host alias, the value after \"Host\" in the rendered block."},
						"hostname": schema.StringAttribute{Required: true, Description: "HostName value."},
						"user":     schema.StringAttribute{Required: true, Description: "User value."},
					},
				},
			},
			"identity_file": schema.StringAttribute{
				Required:    true,
				Description: "IdentityFile value shared by every node in this resource.",
			},
			"known_hosts_file": schema.StringAttribute{
				Required:    true,
				Description: "UserKnownHostsFile value shared by every node in this resource.",
			},
			"strict_host_key_checking": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
				Description: "Renders as StrictHostKeyChecking yes/no.",
			},
			"password_authentication": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Renders as PasswordAuthentication yes/no.",
			},
			"config_path": schema.StringAttribute{
				Computed:    true,
				Description: "Absolute path of the written config file.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *HostConfigResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data hostConfigModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.writeHostConfig(&data, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *HostConfigResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data hostConfigModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.writeHostConfig(&data, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Config reparsing refreshes all tracked attributes, forcing out-of-band edits to surface
// as drift instead of false path-only convergence.
func (r *HostConfigResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data hostConfigModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Only a confirmed-absent file invalidates the resource. Any other read error MUST
	// surface as a diagnostic instead of removing state because the next apply would
	// unnecessarily recreate and overwrite an existing config file.
	content, err := os.ReadFile(data.ConfigPath.ValueString())
	if err != nil {
		if !os.IsNotExist(err) {
			resp.Diagnostics.AddError("sshclient_host_config: read", err.Error())
			return
		}
		resp.State.RemoveResource(ctx)
		return
	}

	parsed := sshops.ParseHostConfig(string(content))
	data.IdentityFile = types.StringValue(parsed.IdentityFile)
	data.KnownHostsFile = types.StringValue(parsed.KnownHostsFile)
	data.StrictHostKeyChecking = types.BoolValue(parsed.StrictHostKeyChecking)
	data.PasswordAuthentication = types.BoolValue(parsed.PasswordAuthentication)
	data.Nodes = make([]hostConfigNodeModel, len(parsed.Nodes))
	for i, node := range parsed.Nodes {
		data.Nodes[i] = hostConfigNodeModel{
			Alias:    types.StringValue(node.Alias),
			Hostname: types.StringValue(node.Hostname),
			User:     types.StringValue(node.User),
		}
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *HostConfigResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data hostConfigModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := os.Remove(data.ConfigPath.ValueString()); err != nil && !os.IsNotExist(err) {
		resp.Diagnostics.AddError("sshclient_host_config: delete", err.Error())
	}
}

// writeHostConfig resolves the home directory and delegates SSH host configuration rendering
// to sshops.WriteHostConfig. On success, writeHostConfig MUST set ConfigPath on data and
// return true. On failure, writeHostConfig MUST append the error to diags and return false.
func (r *HostConfigResource) writeHostConfig(data *hostConfigModel, diags *diag.Diagnostics) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		diags.AddError("sshclient_host_config: resolve home directory", err.Error())
		return false
	}

	nodes := make([]sshops.HostConfigNode, 0, len(data.Nodes))
	for _, n := range data.Nodes {
		nodes = append(nodes, sshops.HostConfigNode{
			Alias:    n.Alias.ValueString(),
			Hostname: n.Hostname.ValueString(),
			User:     n.User.ValueString(),
		})
	}

	path, err := sshops.WriteHostConfig(home, data.ConfigName.ValueString(), sshops.HostConfigSpec{
		Nodes:                  nodes,
		IdentityFile:           data.IdentityFile.ValueString(),
		KnownHostsFile:         data.KnownHostsFile.ValueString(),
		StrictHostKeyChecking:  data.StrictHostKeyChecking.ValueBool(),
		PasswordAuthentication: data.PasswordAuthentication.ValueBool(),
	})
	if err != nil {
		diags.AddError("sshclient_host_config: render", err.Error())
		return false
	}
	data.ConfigPath = types.StringValue(path)
	return true
}
