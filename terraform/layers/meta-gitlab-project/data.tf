
data "terraform_remote_state" "group_topology" {
  backend = "http"
  config = {
    username = "oauth2"
    password = var.gitlab_state_token
    address  = "https://gitlab.com/api/v4/projects/84608830/terraform/state/group-topology"
  }
}
