
locals {
  # Mirrors the nested service and component shape of global_topology_identity in platform.
  service_catalog = {
    harbor-origin = {
      frontend = {
        nodes = [
          { alias = "harbor-origin-frontend", hostname = "192.168.122.50", user = "operator" },
        ]
      }
    }
    spire-parent = {
      frontend = {
        nodes = [
          { alias = "spire-parent-frontend", hostname = "192.168.122.51", user = "operator" },
        ]
      }
    }
    etcd = {
      cluster = {
        nodes = [
          { alias = "etcd-0", hostname = "192.168.122.60", user = "operator" },
          { alias = "etcd-1", hostname = "192.168.122.61", user = "operator" },
          { alias = "etcd-2", hostname = "192.168.122.62", user = "operator" },
        ]
      }
    }
    talos = {
      worker = {
        # Talos Linux omits an SSH daemon and uses talosctl over gRPC with mTLS.
        nodes = [
          { alias = "talos-worker-0", hostname = "192.168.122.70", user = "operator" },
          { alias = "talos-worker-1", hostname = "192.168.122.71", user = "operator" },
          { alias = "talos-worker-2", hostname = "192.168.122.72", user = "operator" },
        ]
      }
    }
  }

  # Matches the cluster_name key format expected in platform.
  flattened_catalog = merge([
    for service, components in local.service_catalog : {
      for component, spec in components :
      "platform-${service}-${component}" => spec
    }
  ]...)

  ssh_enabled_keys = toset([
    "platform-harbor-origin-frontend",
    "platform-etcd-cluster",
  ])

  # Disables strict host key checking to avoid manual known_hosts edits across frequent etcd rebuilds on a host only network.
  strict_host_key_checking_disabled_keys = toset([
    "platform-etcd-cluster",
  ])

  hosts = {
    for key, spec in local.flattened_catalog : key => merge(spec, {
      enabled                  = contains(local.ssh_enabled_keys, key)
      strict_host_key_checking = !contains(local.strict_host_key_checking_disabled_keys, key)
    })
  }

  # Projects only the fields required by each module schema to let omitted attributes fall back to optional() defaults.
  identity_hosts = {
    for key, spec in local.hosts : key => {
      enabled                  = spec.enabled
      nodes                    = spec.nodes
      strict_host_key_checking = spec.strict_host_key_checking
    }
  }

  known_host_hosts = {
    for key, spec in local.hosts : key => {
      enabled = spec.enabled
      nodes   = spec.nodes
    }
  }
}
