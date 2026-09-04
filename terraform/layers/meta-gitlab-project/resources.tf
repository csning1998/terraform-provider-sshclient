
module "baseline" {
  source = "../../modules/project-baseline"

  name         = "terraform-provider-sshclient"
  description  = "Terraform provider managing local SSH client state (ssh_config Include directives, known_hosts entries) for freshly provisioned hosts."
  visibility   = "public"
  namespace_id = data.terraform_remote_state.group_topology.outputs.subgroup_ids["terraform"]

  claude_api_key = var.claude_api_key
}
