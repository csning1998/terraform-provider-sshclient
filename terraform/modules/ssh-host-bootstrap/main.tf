
locals {
  # var.hosts is expected to contain the complete target host catalog. Filtering enabled
  # entries within local.enabled_hosts preserves inactive host declarations in calling
  # configurations.
  enabled_hosts = { for key, host in var.hosts : key => host if host.enabled }
}

resource "sshclient_known_host" "this" {
  for_each = local.enabled_hosts

  config_name = each.key
  hosts       = [for node in each.value.nodes : node.hostname]
  poll        = each.value.poll
}

resource "sshclient_identity_key" "this" {
  for_each = local.enabled_hosts

  name      = "id_${each.value.identity_algorithm}_${each.key}"
  algorithm = each.value.identity_algorithm
}

resource "sshclient_host_config" "this" {
  for_each = local.enabled_hosts

  config_name              = each.key
  nodes                    = each.value.nodes
  identity_file            = sshclient_identity_key.this[each.key].private_key_path
  known_hosts_file         = sshclient_known_host.this[each.key].known_hosts_path
  strict_host_key_checking = each.value.strict_host_key_checking
  password_authentication  = each.value.password_authentication
}

resource "sshclient_config_include" "this" {
  for_each = local.enabled_hosts

  include_path = sshclient_host_config.this[each.key].config_path
}
