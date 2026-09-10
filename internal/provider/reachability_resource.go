package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops"
)

var _ resource.Resource = &ReachabilityResource{}

func NewReachabilityResource() resource.Resource { return &ReachabilityResource{} }

type ReachabilityResource struct{}

type reachabilityModel struct {
	ConfigName types.String `tfsdk:"config_name"`
	Hosts      types.List   `tfsdk:"hosts"`
	ID         types.String `tfsdk:"id"`
}

func (r *ReachabilityResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_reachability"
}

func (r *ReachabilityResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Blocks until every listed host accepts a TCP dial and SSH handshake. Makes no host-key trust decision and writes no file: a caller gates a later step (e.g. an ansible_playbook_run action) on this resource instead of racing a guest still booting.",
		Attributes: map[string]schema.Attribute{
			"config_name": schema.StringAttribute{
				Required:    true,
				Description: "Identifier for this reachability check, used only to label plan output.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"hosts": schema.ListAttribute{
				Required:    true,
				ElementType: types.StringType,
				Description: "Hostnames or addresses to wait for.",
				PlanModifiers: []planmodifier.List{
					listplanmodifier.RequiresReplace(),
				},
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
				},
			},
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Set to config_name once every host has confirmed reachable.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *ReachabilityResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data reachabilityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var hosts []string
	resp.Diagnostics.Append(data.Hosts.ElementsAs(ctx, &hosts, false)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := sshops.WaitForHostsReachable(ctx, hosts, tfLogger{ctx}); err != nil {
		resp.Diagnostics.AddError("sshclient_reachability: wait", err.Error())
		return
	}

	data.ID = data.ConfigName
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Update MUST NOT be reachable because every configurable attribute enforces RequiresReplace.
// A future schema change lifting RequiresReplace could still route an update call here.
// Update returns an error diagnostic instead of writing state derived from an unknown id.
func (r *ReachabilityResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError(
		"sshclient_reachability: update not supported",
		"All configurable attributes enforce RequiresReplace; Update MUST NOT be reached.",
	)
}

// Read is a no-op. Historical reachability status is not persisted in state.
// Target host verification MUST occur exclusively during resource creation.
func (r *ReachabilityResource) Read(_ context.Context, _ resource.ReadRequest, _ *resource.ReadResponse) {
}

func (r *ReachabilityResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}
