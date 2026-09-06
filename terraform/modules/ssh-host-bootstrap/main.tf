
locals {
  # var.known_host_hosts is expected to contain the complete target host catalog. Filtering
  # enabled entries within local.enabled_hosts preserves inactive host declarations in calling
  # configurations.
  enabled_hosts = { for key, host in var.known_host_hosts : key => host if host.enabled }
}

resource "sshclient_known_host" "this" {
  for_each = local.enabled_hosts

  config_name = each.key
  hosts       = [for node in each.value.nodes : node.hostname]
  poll        = each.value.poll
}
