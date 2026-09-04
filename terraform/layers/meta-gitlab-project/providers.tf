
terraform {
  required_version = ">= 1.14.0"
  required_providers {
    gitlab = {
      source  = "gitlabhq/gitlab"
      version = "19.2.0"
    }
  }

  backend "http" {
    address        = "https://gitlab.com/api/v4/projects/86090557/terraform/state/meta-gitlab-project"
    lock_address   = "https://gitlab.com/api/v4/projects/86090557/terraform/state/meta-gitlab-project/lock"
    unlock_address = "https://gitlab.com/api/v4/projects/86090557/terraform/state/meta-gitlab-project/lock"
    lock_method    = "POST"
    unlock_method  = "DELETE"
    retry_wait_min = 5
  }
}

provider "gitlab" {
  # Authenticates via the GITLAB_TOKEN environment variable. Tokens scoped exclusively to read_api (such as local._gl_creds)
  # SHALL NOT be used due to insufficient write permissions for gitlab_project and gitlab_branch_protection resources.
}
