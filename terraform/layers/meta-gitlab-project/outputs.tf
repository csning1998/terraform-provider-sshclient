
output "project_id" {
  description = "Numeric identifier of the project 'terraform-provider-sshclient'."
  value       = module.provisioner_gitlab_project.project_id
}
