package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

func resourceSchema(t *testing.T, r resource.Resource) schema.Schema {
	t.Helper()
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func boolAttribute(t *testing.T, s schema.Schema, name string) schema.BoolAttribute {
	t.Helper()
	attr, ok := s.Attributes[name]
	if !ok {
		t.Fatalf("attribute %q absent from schema", name)
	}
	boolAttr, ok := attr.(schema.BoolAttribute)
	if !ok {
		t.Fatalf("attribute %q has type %T; type MUST be schema.BoolAttribute", name, attr)
	}
	return boolAttr
}

// Every optional boolean must resolve to a concrete state value.
// Omitting both Computed and a default leaves the attribute null,
// rendering plan output inconsistently with sibling boolean attributes.
func TestOptionalBooleansCarryComputedDefaults(t *testing.T) {
	cases := []struct {
		resourceName string
		resource     resource.Resource
		attributes   []string
	}{
		{"sshclient_known_host", NewKnownHostResource(), []string{"poll"}},
		{"sshclient_host_config", NewHostConfigResource(), []string{"strict_host_key_checking", "password_authentication"}},
	}

	for _, tc := range cases {
		t.Run(tc.resourceName, func(t *testing.T) {
			s := resourceSchema(t, tc.resource)
			for _, name := range tc.attributes {
				assertOptionalBooleanCarriesComputedDefault(t, s, tc.resourceName, name)
			}
		})
	}
}

func assertOptionalBooleanCarriesComputedDefault(t *testing.T, s schema.Schema, resourceName, name string) {
	t.Helper()
	attr := boolAttribute(t, s, name)
	if !attr.Optional {
		t.Errorf("%s.%s is not Optional", resourceName, name)
	}
	if !attr.Computed {
		t.Errorf("%s.%s declares Optional without Computed; both MUST be declared together to guarantee state holds a concrete value", resourceName, name)
	}
	if attr.Default == nil {
		t.Errorf("%s.%s does not declare a Default; a static default matching its documented behaviour MUST be declared", resourceName, name)
	}
}

// A schema attribute without a description leaves its description field empty in the
// registry documentation.
func TestEveryAttributeCarriesADescription(t *testing.T) {
	resources := map[string]resource.Resource{
		"sshclient_known_host":     NewKnownHostResource(),
		"sshclient_config_include": NewConfigIncludeResource(),
		"sshclient_identity_key":   NewIdentityKeyResource(),
		"sshclient_host_config":    NewHostConfigResource(),
		"sshclient_reachability":   NewReachabilityResource(),
	}

	for name, r := range resources {
		t.Run(name, func(t *testing.T) {
			s := resourceSchema(t, r)
			if s.Description == "" {
				t.Errorf("%s does not declare a resource-level description", name)
			}
			for attrName, attr := range s.Attributes {
				if attr.GetDescription() == "" {
					t.Errorf("%s.%s does not declare a description", name, attrName)
				}
			}
		})
	}
}
