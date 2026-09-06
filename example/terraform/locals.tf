
locals {
  # Illustrates the shape a consuming project's own service catalog typically has: nested by
  # service, then component, matching platform's global_topology_identity structure.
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
        # Talos Linux administration occurs exclusively through talosctl over gRPC with
        # mTLS because the operating system omits an SSH daemon.
        nodes = [
          { alias = "talos-worker-0", hostname = "192.168.122.70", user = "operator" },
          { alias = "talos-worker-1", hostname = "192.168.122.71", user = "operator" },
          { alias = "talos-worker-2", hostname = "192.168.122.72", user = "operator" },
        ]
      }
    }
  }

  # Flattens the two-level catalog into the flat project-service-component key convention
  # var.hosts expects, mirroring platform's cluster_name construction.
  flattened_catalog = merge([
    for service, components in local.service_catalog : {
      for component, spec in components :
      "platform-${service}-${component}" => spec
    }
  ]...)

  # Every catalog entry appears in var.hosts. Only these keys opt into real SSH access.
  ssh_enabled_keys = toset([
    "platform-harbor-origin-frontend",
    "platform-etcd-cluster",
  ])

  # etcd's cluster network is host-only and rebuilt often. Relaxing strict host key checking
  # avoids a manual known_hosts edit on every rebuild for this one cluster.
  strict_host_key_checking_disabled_keys = toset([
    "platform-etcd-cluster",
  ])

  hosts = {
    for key, spec in local.flattened_catalog : key => merge(spec, {
      enabled                  = contains(local.ssh_enabled_keys, key)
      strict_host_key_checking = !contains(local.strict_host_key_checking_disabled_keys, key)
    })
  }
}
