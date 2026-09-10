package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// TestReachabilityUpdateFailsLoudly reproduces the review finding that Update silently copies
// the plan into state. A future schema change lifting RequiresReplace could route an update
// call here. Update MUST return an error diagnostic instead of writing state silently.
func TestReachabilityUpdateFailsLoudly(t *testing.T) {
	resp := &resource.UpdateResponse{}
	(&ReachabilityResource{}).Update(context.Background(), resource.UpdateRequest{}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("Update returned without an error diagnostic; Update MUST NOT be reachable given RequiresReplace on every attribute")
	}
}

// TestReachabilityHostsRequireAtLeastOne reproduces the review finding that an empty hosts
// list passes schema validation and only fails deep inside WaitForHostsReachable with a
// generic apply-time error, instead of surfacing at plan time with attribute-level context.
func TestReachabilityHostsRequireAtLeastOne(t *testing.T) {
	s := resourceSchema(t, NewReachabilityResource())
	hostsAttr, ok := s.Attributes["hosts"].(schema.ListAttribute)
	if !ok {
		t.Fatalf("hosts attribute has type %T; type MUST be schema.ListAttribute", s.Attributes["hosts"])
	}

	empty, diags := types.ListValue(types.StringType, []attr.Value{})
	if diags.HasError() {
		t.Fatalf("build empty list value: %v", diags)
	}

	req := validator.ListRequest{Path: path.Root("hosts"), ConfigValue: empty}
	resp := &validator.ListResponse{}
	for _, v := range hostsAttr.Validators {
		v.ValidateList(context.Background(), req, resp)
	}
	if !resp.Diagnostics.HasError() {
		t.Fatal("an empty hosts list passed validation; hosts MUST declare a SizeAtLeast(1) validator")
	}
}
