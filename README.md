# terraform-provider-sshclient

Terraform provider for managing local SSH client state under `~/.ssh`, covering `known_hosts` records, identity keypairs, `ssh_config` `Host` blocks, `Include` directives, and SSH reachability gates.

## Section 1. Overview

### Item A. Scope

`terraform-provider-sshclient` modifies files solely inside `~/.ssh` on the local machine. The provider omits remote state management and remote SSH command execution. Declarative resources replace `hashicorp/local` and `local-exec` provisioners to respect ephemeral value constraints.

### Item B. Resources

Five resources are registered in `internal/provider/provider.go`.

- `sshclient_known_host`
    - Scans public host keys from reachable targets and writes records to `~/.ssh/known_hosts_<config_name>`.
    - Retries within `sshops.PollBudget` when `poll` is `true` and tracks `content_hash` to surface out of band edits as drift.
- `sshclient_identity_key`
    - Generates an `ed25519` or `rsa` keypair at `~/.ssh/<name>` and `~/.ssh/<name>.pub`.
    - Supports `terraform import` by detecting the key algorithm from the existing public key file.
- `sshclient_host_config`
    - Renders `Host` blocks to `~/.ssh/ssh_<config_name>` with shared `identity_file`, `known_hosts_file`, `strict_host_key_checking`, and `password_authentication` settings.
    - Reparses the file during refresh to surface out of band edits as drift.
- `sshclient_config_include`
    - Manages an `Include <include_path>` directive prepended to `~/.ssh/config`.
- `sshclient_reachability`
    - Polls TCP dials and SSH handshakes until every target in `hosts` responds.
    - Discards received host keys and writes zero local files.

### Item C. Modules

Two modules under `terraform/modules/` separate local file generation from live host scanning.

- `terraform/modules/ssh-identity-bootstrap`
    - Aggregates `sshclient_identity_key`, `sshclient_host_config`, and `sshclient_config_include` behind `identity_hosts`.
    - Applies prior to guest creation because every underlying resource accesses only the local filesystem.
- `terraform/modules/ssh-host-bootstrap`
    - Wraps `sshclient_known_host` behind `known_host_hosts`.
    - Applies only after target hosts accept connections, typically ordered via `depends_on` or resource references.

Both modules default `enabled` to `false` and reject empty keys, `.`, `..`, `/`, and `\` in map keys. Callers using both modules pass matching map keys to each module because `ssh-identity-bootstrap` derives `known_hosts_file` from `~/.ssh/known_hosts_<key>` unless `known_hosts_path` overrides the derived path. Passing legacy `identity_algorithm`, `strict_host_key_checking`, or `password_authentication` fields to `ssh-host-bootstrap` causes silent removal during Terraform object conversion since the reduced schema omits those attributes. Callers requiring readiness gating without writing `known_hosts` invoke `sshclient_reachability` directly. Dynamic catalog usage resides in `example/terraform`.

## Section 2. Installation and Development

### Item A. Registry Installation

Published releases resolve from `registry.terraform.io/csning1998/sshclient`.

```hcl
terraform {
  required_providers {
    sshclient = {
      source  = "csning1998/sshclient"
      version = "~> 0.2.0"
    }
  }
}
```

### Item B. Local Build and Test

Compile, vet, and test the Go module with the race detector enabled.

```bash
go build -o bin/terraform-provider-sshclient ./cmd/terraform-provider-sshclient
go vet ./...
go test -race ./...
```

For local provider development prior to tagging a release, point `dev_overrides` in `~/.terraformrc` at the absolute directory of the compiled binary.

```hcl
provider_installation {
  dev_overrides {
    "registry.terraform.io/csning1998/sshclient" = "/absolute/path/to/terraform-provider-sshclient/bin"
  }
  direct {}
}
```

### Item C. Release Packaging

Terraform plugin protocol `6.0` is declared in `terraform-registry-manifest.json`. Provider tags use the `v` prefix defined in `.gitlab/versioning.yml` and trigger `.github/workflows/release.yml` through GoReleaser. Module tags such as `ssh-host-bootstrap-X.Y.Z` follow an independent sequence from provider tags.
