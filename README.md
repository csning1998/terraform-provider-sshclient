# terraform-provider-sshclient

A Terraform provider which manages local SSH client state, specifically `known_hosts` entries, identity keypairs, and `ssh_config` `Host` blocks required for operator host access.

## Section 1. Introduction

### Item A. Scope

This provider modifies configuration files only within the local host's `~/.ssh` directory. It does not manage remote state or run commands over SSH. Standard `hashicorp/local` resources and `local-exec` provisioners are avoided due to ephemeral value constraints and declared-resource architectural guidelines.

### Item B. Resources

**sshclient_known_host**: Retrieves public host keys for target endpoints and writes formatted key records to `~/.ssh/known_hosts_<config_name>`. The `poll` attribute configures retry loops during target availability checks.

**sshclient_identity_key**: Generates public and private keypairs at `~/.ssh/<name>` and `~/.ssh/<name>.pub`. The `algorithm` attribute accepts `ed25519` (default) or `rsa`.

**sshclient_host_config**: Renders SSH `Host` configuration blocks to `~/.ssh/ssh_<config_name>`. The `identity_file`, `known_hosts_file`, `strict_host_key_checking`, and `password_authentication` parameters apply uniformly across all elements in `nodes`.

**sshclient_config_include**: Manages an `Include <include_path>` directive prepended to `~/.ssh/config`.

### Item C. Modules

Two modules split the four resources along a single axis: `sshclient_known_host` requires a live, reachable target, and the other three resources do not.

**`terraform/modules/ssh-identity-bootstrap`** aggregates `sshclient_identity_key`, `sshclient_host_config`, and `sshclient_config_include` behind a single `identity_hosts` input map. A caller MAY apply this module before any target host exists.

**`terraform/modules/ssh-host-bootstrap`** aggregates `sshclient_known_host` alone behind its own `known_host_hosts` input map. A caller MUST apply this module only after the target hosts are reachable, typically gated by a `depends_on` or `triggers` reference to the resource which creates those hosts.

Both modules share the `enabled`-attribute-defaults-to-`false` convention and the same map-key path-safety validation. A caller which uses both modules for one host set MUST pass the same map key to each, because the `known_hosts_file` attribute of `ssh-identity-bootstrap` is derived from the `~/.ssh/known_hosts_<key>` path formula of `ssh-host-bootstrap` rather than from a cross-module reference. A host entry MAY override that formula by setting an explicit `known_hosts_path` on the entry itself.

A pre-split entry which still sets `identity_algorithm`, `strict_host_key_checking`, or `password_authentication` on an `ssh-host-bootstrap` host is silently dropped by the object type conversion of Terraform, because the reduced schema of `ssh-host-bootstrap` declares none of the three. Neither module nor Terraform itself reports an error for this case. A caller migrating from the pre-split module MUST move those three attributes to the matching entry in `ssh-identity-bootstrap` by hand. Implementation patterns and dynamic catalog integration examples are located in `example/terraform`.

## Section 2. Development

### Item A. Golang Directory

1. **Build**: Compiles the provider binary to `bin/terraform-provider-sshclient`.

    ```bash
    go build -o bin/terraform-provider-sshclient ./cmd/terraform-provider-sshclient
    ```

2. **Test**: Executes all unit and integration test packages across the codebase.

    ```bash
    go test ./...
    ```

### Item B. Local Installation

Local development requires provider resolution override via `~/.terraformrc` rather than registry discovery. The `dev_overrides` configuration MUST reference the absolute directory path of the compiled binary:

```hcl
provider_installation {
    dev_overrides {
        "local/csning1998-lab/sshclient" = "/absolute/path/to/terraform-provider-sshclient/bin"
    }
    direct {}
}
```
