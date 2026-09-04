
variable "gitlab_state_token" {
  description = "OAuth2 token authenticating terraform_remote_state reads against GitLab's project-scoped Terraform state API. Injected via TF_VAR_gitlab_state_token."
  type        = string
  sensitive   = true
}

variable "claude_api_key" {
  description = "Specifies the Anthropic API key consumed by this project's claude-code-review CI job."
  type        = string
  default     = ""
  sensitive   = true
}

variable "gemini_api_key" {
  description = "Specifies the Google AI Studio API key consumed by this project's gemini-code-review CI job."
  type        = string
  default     = ""
  sensitive   = true
}
