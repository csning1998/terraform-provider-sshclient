
module "provisioner_gitlab_project" {
  source  = "gitlab.com/csning1998-lab/provisioner-gitlab-project/gitlab"
  version = "0.2.0"

  name         = "terraform-provider-sshclient"
  description  = "Terraform provider managing local SSH client state (ssh_config Include directives, known_hosts entries) for freshly provisioned hosts."
  visibility   = "public"
  namespace_id = tonumber(local.gitlab_subgroup_ids["utilities"])

  only_allow_merge_if_pipeline_succeeds = true
  inbound_job_token_scope_project_ids   = var.inbound_job_token_scope_project_ids
}

module "workload_identity_federation" {
  source  = "gitlab.com/csning1998-lab/provisioner-workload-identity-federation/gitlab"
  version = "0.7.0"

  gitlab_url = var.gitlab_url

  gitlab_project = {
    id   = module.provisioner_gitlab_project.project_id
    path = module.provisioner_gitlab_project.full_path
    code = "terraform-provider-sshclient"
  }

  anthropic_federation = {
    issuer_id       = local.ai_provider["anthropic"].issuer_id
    organization_id = local.ai_provider["anthropic"].organization_id
  }

  google_federation = {
    project_id     = local.ai_provider["google-cloud"].project_id
    project_number = local.ai_provider["google-cloud"].project_number
    pool_id        = local.ai_provider["google-cloud"].pool_id
    provider_id    = local.ai_provider["google-cloud"].provider_id
  }

  azure_federation = {
    tenant_id            = local.ai_provider["azure"].tenant_id
    subscription_id      = local.ai_provider["azure"].subscription_id
    cognitive_account_id = local.ai_provider["azure"].cognitive_account_id
    openai_endpoint      = local.ai_provider["azure"].openai_endpoint
    subjects = [
      "project_path:${module.provisioner_gitlab_project.full_path}:ref_type:branch:ref:main",
    ]
  }
}

module "github_mirror" {
  source  = "gitlab.com/csning1998-lab/provisioner-github-mirror/gitlab"
  version = "0.4.0"

  gitlab_project_id = module.provisioner_gitlab_project.project_id

  github_repository = {
    name  = "terraform-provider-sshclient"
    owner = var.github_owner
  }
}

# The removed block drops module.code_reviewer from the state and leaves the reviewer CI variables managed by ./governance of parent-group-governance in place.
removed {
  from = module.code_reviewer

  lifecycle {
    destroy = false
  }
}

moved {
  from = module.baseline.gitlab_project.this
  to   = module.provisioner_gitlab_project.gitlab_project.this
}

moved {
  from = module.baseline.gitlab_branch_protection.main
  to   = module.provisioner_gitlab_project.gitlab_branch_protection.main
}
