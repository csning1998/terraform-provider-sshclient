package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops"
)

var _ resource.Resource = &KnownHostResource{}

func NewKnownHostResource() resource.Resource { return &KnownHostResource{} }

type KnownHostResource struct{}

type knownHostModel struct {
	ConfigName     types.String `tfsdk:"config_name"`
	Hosts          types.List   `tfsdk:"hosts"`
	Poll           types.Bool   `tfsdk:"poll"`
	KnownHostsPath types.String `tfsdk:"known_hosts_path"`
	ContentHash    types.String `tfsdk:"content_hash"`
}

// knownHostsHash returns the digest Read compares against the recorded content_hash to detect
// an out-of-band edit or a host key rotation which a path-only existence check cannot observe.
func knownHostsHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (r *KnownHostResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_known_host"
}

func (r *KnownHostResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Scans SSH host keys for a set of hosts and writes them to ~/.ssh/known_hosts_<config_name>.",
		Attributes: map[string]schema.Attribute{
			"config_name": schema.StringAttribute{
				Required:    true,
				Description: "Suffix identifying the known_hosts file: ~/.ssh/known_hosts_<config_name>.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"hosts": schema.ListAttribute{
				Required:    true,
				ElementType: types.StringType,
				Description: "Hostnames or addresses to scan for an SSH host key.",
			},
			"poll": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: fmt.Sprintf("Waits up to %d seconds per host for SSH to become reachable instead of failing on the first unreachable host.", int(sshops.PollBudget.Seconds())),
			},
			"known_hosts_path": schema.StringAttribute{
				Computed:    true,
				Description: "Absolute path of the written known_hosts file.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"content_hash": schema.StringAttribute{
				Computed:    true,
				Description: "SHA-256 digest of the known_hosts file recorded at the last successful scan, letting Read detect an out-of-band edit or a host key rotation.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *KnownHostResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data knownHostModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.scanKnownHosts(ctx, &data, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *KnownHostResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data knownHostModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.scanKnownHosts(ctx, &data, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *KnownHostResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data knownHostModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Only a confirmed-absent file invalidates the resource on a read error. Any other read
	// error MUST surface as a diagnostic instead of removing state because the next apply
	// would unnecessarily rescan and overwrite host keys the operator still trusts.
	content, err := os.ReadFile(data.KnownHostsPath.ValueString())
	if err != nil {
		if !os.IsNotExist(err) {
			resp.Diagnostics.AddError("sshclient_known_host: read known_hosts", err.Error())
			return
		}
		resp.State.RemoveResource(ctx)
		return
	}

	// A hash absent from state models an upgrade from a version predating content_hash, adopting
	// the current content as the new baseline. A hash present but mismatched models an
	// out-of-band edit or host key rotation, which Read MUST surface as removed state.
	currentHash := knownHostsHash(content)
	if !data.ContentHash.IsNull() && data.ContentHash.ValueString() != currentHash {
		resp.State.RemoveResource(ctx)
		return
	}
	data.ContentHash = types.StringValue(currentHash)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *KnownHostResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data knownHostModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := os.Remove(data.KnownHostsPath.ValueString()); err != nil && !os.IsNotExist(err) {
		resp.Diagnostics.AddError("sshclient_known_host: delete", err.Error())
	}
}

// scanKnownHosts resolves the home directory and the planned hosts list, then delegates
// scanning to sshops.ScanKnownHosts, setting KnownHostsPath and returning true on success,
// or appending the error to diags and returning false on failure.
func (r *KnownHostResource) scanKnownHosts(ctx context.Context, data *knownHostModel, diags *diag.Diagnostics) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		diags.AddError("sshclient_known_host: resolve home directory", err.Error())
		return false
	}

	var hosts []string
	diags.Append(data.Hosts.ElementsAs(ctx, &hosts, false)...)
	if diags.HasError() {
		return false
	}

	if err := sshops.ScanKnownHosts(ctx, home, data.ConfigName.ValueString(), data.Poll.ValueBool(), hosts, tfLogger{ctx}); err != nil {
		diags.AddError("sshclient_known_host: scan", err.Error())
		return false
	}
	knownHostsPath := filepath.Join(home, ".ssh", "known_hosts_"+data.ConfigName.ValueString())
	content, err := os.ReadFile(knownHostsPath)
	if err != nil {
		diags.AddError("sshclient_known_host: read known_hosts", err.Error())
		return false
	}
	data.KnownHostsPath = types.StringValue(knownHostsPath)
	data.ContentHash = types.StringValue(knownHostsHash(content))
	return true
}
