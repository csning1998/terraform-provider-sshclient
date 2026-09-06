variables {
  identity_hosts = {}
}

# A failed run skips every later run in the same file. The passing guard therefore runs
# first, ahead of the two reproduction runs.

run "accepts_hyphenated_and_underscored_keys" {
  command = plan

  variables {
    identity_hosts = {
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
    identity_hosts = {
      "bad/key" = {
        enabled = false
        nodes = [
          { alias = "node-0", hostname = "10.0.0.1", user = "operator" },
        ]
      }
    }
  }

  # The validation block on var.identity_hosts rejects a path separator in a map key at
  # plan time, before the key ever reaches the apply-time validateName check inside
  # sshclient_identity_key.
  expect_failures = [var.identity_hosts]
}

run "rejects_traversal_segment_in_key" {
  command = plan

  variables {
    identity_hosts = {
      ".." = {
        enabled = false
        nodes = [
          { alias = "node-0", hostname = "10.0.0.1", user = "operator" },
        ]
      }
    }
  }

  expect_failures = [var.identity_hosts]
}
