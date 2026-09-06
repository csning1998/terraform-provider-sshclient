variables {
  known_host_hosts = {}
}

# A failed run skips every later run in the same file. The passing guard therefore runs
# first, ahead of the two reproduction runs.

run "accepts_hyphenated_and_underscored_keys" {
  command = plan

  variables {
    known_host_hosts = {
      "platform-harbor-origin-frontend" = {
        enabled = false
        nodes = [
          { alias = "node-0", hostname = "10.0.0.1", user = "operator" },
        ]
      }
      "platform_etcd_cluster" = {
        enabled = false
        nodes = [
          { alias = "node-1", hostname = "10.0.0.2", user = "operator" },
        ]
      }
    }
  }
}

run "rejects_path_separator_in_key" {
  command = plan

  variables {
    known_host_hosts = {
      "bad/key" = {
        enabled = false
        nodes = [
          { alias = "node-0", hostname = "10.0.0.1", user = "operator" },
        ]
      }
    }
  }

  # The validation block on var.known_host_hosts rejects a path separator in a map key at
  # plan time, before the key ever reaches the apply-time validateName check inside
  # sshclient_known_host.
  expect_failures = [var.known_host_hosts]
}

run "rejects_traversal_segment_in_key" {
  command = plan

  variables {
    known_host_hosts = {
      ".." = {
        enabled = false
        nodes = [
          { alias = "node-0", hostname = "10.0.0.1", user = "operator" },
        ]
      }
    }
  }

  expect_failures = [var.known_host_hosts]
}

run "silently_drops_pre_split_identity_attributes" {
  command = plan

  # The object type conversion of Terraform drops an attribute absent from the declared type
  # during input, before the attribute reaches any expression inside this module. This run
  # documents the silent drop instead of asserting a rejection which Terraform cannot produce.
  variables {
    known_host_hosts = {
      "platform-harbor-origin-frontend" = {
        enabled                  = false
        identity_algorithm       = "ed25519"
        strict_host_key_checking = true
        password_authentication  = false
        nodes = [
          { alias = "node-0", hostname = "10.0.0.1", user = "operator" },
        ]
      }
    }
  }
}
