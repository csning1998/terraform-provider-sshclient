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

### Item C. Module

The `terraform/modules/ssh-host-bootstrap` module aggregates the provider resources behind a single `hosts` input map. Each map entry includes an `enabled` attribute defaulting to `false`, keeping every target endpoint inactive until a caller explicitly enables it. Implementation patterns and dynamic catalog integration examples are located in `example/terraform`.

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
