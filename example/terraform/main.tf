
terraform {
  required_providers {
    sshclient = {
      source  = "csning1998/sshclient"
      version = "~> 0.2.0"
    }
  }
}

# Provider block remains empty because each resource resolves the home directory via os.UserHomeDir().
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
