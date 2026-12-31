package main

import (
	"context"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/internal/provider"
)

func main() {
	err := providerserver.Serve(context.Background(), provider.New(), providerserver.ServeOpts{
		Address: "registry.terraform.io/csning1998/sshclient",
	})
	if err != nil {
		log.Fatal(err.Error())
	}
}
