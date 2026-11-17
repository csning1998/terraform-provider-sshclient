package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops"
)

var _ resource.Resource = &IdentityKeyResource{}
var _ resource.ResourceWithImportState = &IdentityKeyResource{}

func NewIdentityKeyResource() resource.Resource { return &IdentityKeyResource{} }

type IdentityKeyResource struct{}

type identityKeyModel struct {
	Name           types.String `tfsdk:"name"`
	Algorithm      types.String `tfsdk:"algorithm"`
	PrivateKeyPath types.String `tfsdk:"private_key_path"`
	PublicKeyPath  types.String `tfsdk:"public_key_path"`
}

func (r *IdentityKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_identity_key"
}

func (r *IdentityKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Generates an SSH keypair at ~/.ssh/<name> (and <name>.pub).",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Key file basename under ~/.ssh.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"algorithm": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Key algorithm: \"ed25519\" or \"rsa\". Defaults to \"ed25519\".",
				Validators: []validator.String{
					stringvalidator.OneOf("ed25519", "rsa"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"private_key_path": schema.StringAttribute{
				Computed:    true,
				Description: "Absolute path of the written private key.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"public_key_path": schema.StringAttribute{
				Computed:    true,
				Description: "Absolute path of the written public key.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *IdentityKeyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data identityKeyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	algorithm := data.Algorithm.ValueString()
	if data.Algorithm.IsUnknown() || algorithm == "" {
		algorithm = "ed25519"
	}

	home, err := os.UserHomeDir()
	if err != nil {
		resp.Diagnostics.AddError("sshclient_identity_key: resolve home directory", err.Error())
		return
	}
	privPath, err := sshops.GenerateKey(home, data.Name.ValueString(), algorithm, false, tfLogger{ctx})
	if err != nil {
		resp.Diagnostics.AddError("sshclient_identity_key: generate", err.Error())
		return
	}

	data.Algorithm = types.StringValue(algorithm)
	data.PrivateKeyPath = types.StringValue(privPath)
	data.PublicKeyPath = types.StringValue(privPath + ".pub")
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Updating is unreachable in practice because name and algorithm declare RequiresReplace and
// are the only attributes a practitioner can configure on this resource.
func (r *IdentityKeyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data identityKeyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *IdentityKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data identityKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Only a confirmed-absent key file invalidates the pair. Any other stat error MUST
	// surface as a diagnostic instead. Removing state within Read would regenerate an
	// existing key, invalidating the half already installed on remote hosts.
	if _, err := os.Stat(data.PrivateKeyPath.ValueString()); err != nil {
		if !os.IsNotExist(err) {
			resp.Diagnostics.AddError("sshclient_identity_key: stat private key", err.Error())
			return
		}
		resp.State.RemoveResource(ctx)
		return
	}
	if _, err := os.Stat(data.PublicKeyPath.ValueString()); err != nil {
		if !os.IsNotExist(err) {
			resp.Diagnostics.AddError("sshclient_identity_key: stat public key", err.Error())
			return
		}
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// ImportState recovers a resource whose Create failed after generating the key file but before
// state was persisted, or whose state file was lost, detecting the algorithm from the key
// material instead of requiring a separate practitioner-supplied value.
func (r *IdentityKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	home, err := os.UserHomeDir()
	if err != nil {
		resp.Diagnostics.AddError("sshclient_identity_key: resolve home directory", err.Error())
		return
	}
	algorithm, privPath, pubPath, err := sshops.IdentityKeyAlgorithm(home, req.ID)
	if err != nil {
		resp.Diagnostics.AddError("sshclient_identity_key: import", err.Error())
		return
	}

	data := identityKeyModel{
		Name:           types.StringValue(req.ID),
		Algorithm:      types.StringValue(algorithm),
		PrivateKeyPath: types.StringValue(privPath),
		PublicKeyPath:  types.StringValue(pubPath),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *IdentityKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data identityKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := os.Remove(data.PrivateKeyPath.ValueString()); err != nil && !os.IsNotExist(err) {
		resp.Diagnostics.AddError("sshclient_identity_key: delete private key", err.Error())
	}
	if err := os.Remove(data.PublicKeyPath.ValueString()); err != nil && !os.IsNotExist(err) {
		resp.Diagnostics.AddError("sshclient_identity_key: delete public key", err.Error())
	}
}
