
# This example requires a dev_overrides entry for local/csning1998-lab/sshclient in
# ~/.terraformrc, pointing at a locally built terraform-provider-sshclient binary.
terraform {
  required_providers {
    sshclient = {
      source = "local/csning1998-lab/sshclient"
    }
  }
}

# sshclient does not declare any provider-level configuration attributes. Every resource
# resolves the home directory itself via os.UserHomeDir().
provider "sshclient" {}

module "ssh_identity_bootstrap" {
  source         = "../../terraform/modules/ssh-identity-bootstrap"
  identity_hosts = local.identity_hosts
}

module "ssh_host_bootstrap" {
  source           = "../../terraform/modules/ssh-host-bootstrap"
  known_host_hosts = local.known_host_hosts
}

output "identity_key_private_paths" {
  value = module.ssh_identity_bootstrap.identity_key_private_paths
}

output "identity_key_public_paths" {
  value = module.ssh_identity_bootstrap.identity_key_public_paths
}

output "host_config_paths" {
  value = module.ssh_identity_bootstrap.host_config_paths
}

output "known_hosts_paths" {
  value = module.ssh_host_bootstrap.known_hosts_paths
}
