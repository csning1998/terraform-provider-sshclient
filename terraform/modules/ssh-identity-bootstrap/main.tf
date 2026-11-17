
locals {
  # var.identity_hosts is expected to contain the complete target host catalog. Filtering enabled
  # entries within local.enabled_hosts preserves inactive host declarations in calling
  # configurations.
  enabled_hosts = { for key, host in var.identity_hosts : key => host if host.enabled }

  # The separate ssh-host-bootstrap module manages sshclient_known_host, because
  # sshclient_known_host requires a live, reachable target. A host entry which leaves
  # known_hosts_path null falls back to the path formula sshclient_known_host itself uses.
  known_hosts_paths = {
    for key, host in local.enabled_hosts : key => coalesce(
      host.known_hosts_path,
      pathexpand("~/.ssh/known_hosts_${key}")
    )
  }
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
  strict_host_key_checking = each.value.strict_host_key_checking
  password_authentication  = each.value.password_authentication
  identity_file            = sshclient_identity_key.this[each.key].private_key_path
  known_hosts_file         = local.known_hosts_paths[each.key]
}

resource "sshclient_config_include" "this" {
  for_each = local.enabled_hosts

  include_path = sshclient_host_config.this[each.key].config_path
}
