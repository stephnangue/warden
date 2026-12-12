---
title: "Manage Warden with Terraform"
description: "Manage what runs in Warden with Terraform or OpenTofu: namespaces, auth methods, policies, roles, groups, entities, providers and credentials."
sidebar:
  label: Overview
added: v0.23
---

The server's file configures the server: its storage, listeners, seal, and who may operate
it. Everything that runs in it, such as namespaces, auth methods, policies, roles, groups,
entities, providers and credentials, you write through Warden's API: with the `warden` CLI,
or with Terraform. The Warden provider works with Terraform and OpenTofu alike.

It needs Warden 0.23.0 or later, and Terraform or OpenTofu 1.11 or later.

## What stays in the server's file

Leave out of Terraform what the server's [`bootstrap` block](/configuration/bootstrap/)
declares: its auth mounts, its groups, and root's `auto_auth_path`. Warden refuses to change
them through the API, so an apply that touches one fails:

```
Error: Updating group platform-admins failed

group "platform-admins" is owned by the server's bootstrap block; edit the server
config and restart instead
PUT sys/identity/group/platform-admins → 400
```

Refer to them by name instead. An auth mount's path is `auth/<name>/`, so the block's
`auth "oidc" "operators"` is `auth/operators/` in a group's rule or an entity's alias.

In the root, when the block declares `auto_auth_path`, a `warden_identity_config` can only
repeat that value, and destroying it fails. Leave that resource out of the root.

## Install the provider

```hcl
terraform {
  required_providers {
    warden = {
      source  = "wardengateway/warden"
      version = "~> 0.1"
    }
  }
}
```

`terraform init`, or `tofu init`, downloads it from the
[Terraform Registry](https://registry.terraform.io/providers/wardengateway/warden/latest)
or the [OpenTofu Registry](https://search.opentofu.org/provider/wardengateway/warden/latest),
and checks its signature.

## Sign in as yourself

On your machine, Terraform uses your `warden login` session. Try it on a dev server. Start
it in a terminal:

```bash
docker run --rm --name warden-dev -p 127.0.0.1:8400:8400 \
  ghcr.io/stephnangue/warden:latest -dev
```

Then sign in from another terminal, with the [`warden` binary](/install/binary/) on your
machine. Terraform reads the session the binary keeps there:

```bash
export WARDEN_ADDR='http://127.0.0.1:8400'
warden login
```

The provider block names the server. With no `role`, it uses your session's,
`warden-admin` here:

```hcl
provider "warden" {
  address = "http://127.0.0.1:8400"
}
```

The provider reads your session each time Terraform starts, and needs it to have at least
5 minutes left. A session lasts an hour: run `warden login` again when it expires.

## A first configuration

A namespace for a support team, whose agents call Claude through Warden. Put it in
`main.tf`, beside the two blocks above:

```hcl
variable "anthropic_api_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "warden_namespace" "support" {
  path = "support"
}

# The team's agents sign in with their SVIDs. A SPIFFE ID's path, such as
# /support/triage, is published as the fact "workload".
resource "warden_auth_spiffe" "mesh" {
  namespace       = warden_namespace.support.path
  path            = "spiffe"
  bound_audiences = ["warden"]
  facts           = { path = "workload" }
}

# Anthropic's API, through Warden, which adds the API key to each request.
resource "warden_provider_mount" "anthropic" {
  namespace   = warden_namespace.support.path
  path        = "anthropic"
  type        = "anthropic"
  description = "Claude, for the support agents."

  config = {
    auto_auth_path = warden_auth_spiffe.mesh.mount_path
  }
}

# The API key, kept in Warden. It is never in the plan or the state.
resource "warden_credential_spec" "anthropic" {
  namespace         = warden_namespace.support.path
  name              = "anthropic-support"
  source            = "local"
  type              = "api_key"
  config_wo         = { api_key = var.anthropic_api_key }
  config_wo_version = 1 # change it to send config_wo again
}

# What a support agent may call: messages, and the list of models.
resource "warden_policy" "claude_messages" {
  namespace = warden_namespace.support.path
  name      = "claude-messages"
  policy    = <<-EOT
    path "anthropic/role/+/gateway/v1/messages" {
      capabilities = ["create"]
    }

    path "anthropic/role/+/gateway/v1/models" {
      capabilities = ["read"]
    }
  EOT
}

# The role an agent runs under: the policy, the key Warden adds for it, and
# the mount it is for.
resource "warden_role" "support" {
  namespace      = warden_namespace.support.path
  name           = "support-agent"
  description    = "Answers customers' questions with Claude."
  policies       = [warden_policy.claude_messages.name]
  cred_spec_name = warden_credential_spec.anthropic.name
  provider_path  = warden_provider_mount.anthropic.mount_path
}

# Every workload under /support/ is granted the role.
resource "warden_group" "support_agents" {
  namespace   = warden_namespace.support.path
  name        = "support-agents"
  type        = "virtual"
  description = "The mesh's support workloads."
  roles       = [warden_role.support.name]
  rules = [
    {
      mount    = [warden_auth_spiffe.mesh.mount_path]
      workload = ["/support/*"]
    },
  ]
}
```

Apply it. A dev server checks no key, so any value does:

```bash
export TF_VAR_anthropic_api_key=sk-ant-example
terraform init
terraform apply
```

```
Warning: Warning from Warden

Creating credential spec anthropic-support: credential spec
"anthropic-support" stores api_key, local source: the spec config is the
credential; keyless_enforcement_level=enforce would refuse this write. ...

Apply complete! Resources: 7 added, 0 changed, 0 destroyed.
```

The warning is Warden's: the key is stored in Warden. In production,
[chain it](/federation/credential-chaining/) from the vault you already have, so that
Warden stores none. A second `terraform plan` shows no changes.

## Bring in what exists

Objects made with the CLI can be brought under Terraform. Write the resource, and an
`import` block that names the object: `<namespace>//<name>`, or the name alone in the
provider's own namespace.

```hcl
import {
  to = warden_policy.list_models
  id = "support//list-models"
}

resource "warden_policy" "list_models" {
  namespace = warden_namespace.support.path
  name      = "list-models"
  policy    = <<-EOT
    path "anthropic/role/+/gateway/v1/models" {
      capabilities = ["read"]
    }
  EOT
}
```

```
Plan: 1 to import, 0 to add, 0 to change, 0 to destroy.
```

Warden never returns a secret, so an import reads none. The next apply sends the secrets
your configuration sets. The provider's guide
[Namespaces, names and import IDs](https://registry.terraform.io/providers/wardengateway/warden/latest/docs/guides/namespaces-names-and-import-ids)
gives the ID of every resource.

## What it manages

Each resource's page in the registry has its arguments and examples:

| What | Resources |
|---|---|
| Namespaces and identity | [`warden_namespace`][namespace], [`warden_identity_config`][identity_config], [`warden_entity`][entity], [`warden_group`][group] |
| Sign-in | [`warden_auth_oidc`][auth_oidc], [`warden_auth_jwt`][auth_jwt], [`warden_auth_kubernetes`][auth_kubernetes], [`warden_auth_cert`][auth_cert], [`warden_auth_spiffe`][auth_spiffe], [`warden_spiffe_trust_domain`][spiffe_trust_domain] |
| Who may do what | [`warden_policy`][policy], [`warden_builtin_policy`][builtin_policy], [`warden_role`][role] |
| Providers and credentials | [`warden_provider_mount`][provider_mount], [`warden_credential_source`][credential_source], [`warden_credential_spec`][credential_spec], [`warden_skill`][skill] |
| The whole server, from the root | [`warden_audit_device`][audit_device], [`warden_oidc_issuer`][oidc_issuer], [`warden_protected_resource`][protected_resource] |

The data source [`warden_caller`][caller] says who Terraform is signed in as, and with which
role.

## Next

- [Run Terraform from a pipeline](/configuration/terraform/pipeline/), with no stored
  secret.
- [Built-in roles](/identity/built-in-roles/): what `warden-admin` and the others may do.

[namespace]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/namespace
[identity_config]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/identity_config
[entity]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/entity
[group]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/group
[auth_oidc]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/auth_oidc
[auth_jwt]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/auth_jwt
[auth_kubernetes]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/auth_kubernetes
[auth_cert]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/auth_cert
[auth_spiffe]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/auth_spiffe
[spiffe_trust_domain]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/spiffe_trust_domain
[policy]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/policy
[builtin_policy]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/builtin_policy
[role]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/role
[provider_mount]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/provider_mount
[credential_source]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/credential_source
[credential_spec]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/credential_spec
[skill]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/skill
[audit_device]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/audit_device
[oidc_issuer]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/oidc_issuer
[protected_resource]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/resources/protected_resource
[caller]: https://registry.terraform.io/providers/wardengateway/warden/latest/docs/data-sources/caller
