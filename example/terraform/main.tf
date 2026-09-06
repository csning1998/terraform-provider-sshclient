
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

module "ssh_bootstrap" {
  source = "../../terraform/modules/ssh-host-bootstrap"
  hosts  = local.hosts
}

output "known_hosts_paths" {
  value = module.ssh_bootstrap.known_hosts_paths
}

output "identity_key_paths" {
  value = module.ssh_bootstrap.identity_key_paths
}

output "config_paths" {
  value = module.ssh_bootstrap.config_paths
}
