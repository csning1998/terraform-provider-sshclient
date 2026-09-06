
variable "identity_hosts" {
  description = "Map of consumer identifiers (e.g., project-service-component cluster_name) to host specifications. Every known host SHOULD be cataloged within this map. The enabled attribute defaults to false to ensure newly defined hosts remain inactive until explicitly enabled."
  type = map(object({
    enabled = optional(bool, false)
    nodes = list(object({
      alias    = string
      hostname = string
      user     = string
    }))
    identity_algorithm       = optional(string, "ed25519")
    strict_host_key_checking = optional(bool, true)
    password_authentication  = optional(bool, false)
    known_hosts_path         = optional(string, null)
  }))

  validation {
    condition = alltrue([
      for key in keys(var.identity_hosts) :
      key != "" && key != "." && key != ".." && !can(regex("[/\\\\]", key))
    ])
    error_message = "Each hosts map key MUST be non-empty and MUST NOT contain a path separator or a \".\"/\"..\" segment. sshclient_identity_key interpolates the key into a filename under the home directory of the operator."
  }
}
