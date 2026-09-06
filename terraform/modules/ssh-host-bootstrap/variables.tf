
variable "known_host_hosts" {
  description = "Map of consumer identifiers (e.g., project-service-component cluster_name) to host specifications consumed by sshclient_known_host. Each entry MUST correspond to a live, reachable target at apply time. The enabled attribute defaults to false to ensure newly defined hosts remain inactive until explicitly enabled."
  type = map(object({
    enabled = optional(bool, false)
    nodes = list(object({
      alias    = string
      hostname = string
      user     = string
    }))
    poll = optional(bool, false)
  }))

  validation {
    condition = alltrue([
      for key in keys(var.known_host_hosts) :
      key != "" && key != "." && key != ".." && !can(regex("[/\\\\]", key))
    ])
    error_message = "Each hosts map key MUST be non-empty and MUST NOT contain a path separator or a \".\"/\"..\" segment. sshclient_known_host interpolates the key into a filename under the home directory of the operator."
  }
}
