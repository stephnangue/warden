---
title: "Run Terraform from a pipeline"
description: "Run Terraform against Warden from CI with the job's own identity token: no stored secret, a sponsor who answers for the pipeline, and separate identities for plan and apply."
sidebar:
  label: From a pipeline
added: v0.23
---

A pipeline has nobody to run `warden login`. It has the identity token its CI system gives
each job, which says which repository and which job it is. The provider presents that
token with each request, and Warden checks it each time, so there is no Warden secret to
create, store or rotate.

This page uses GitHub Actions. The provider's guide
[Sign in from a pipeline](https://registry.terraform.io/providers/wardengateway/warden/latest/docs/guides/sign-in-from-a-pipeline)
shows what changes for GitLab CI, Kubernetes, HCP Terraform and others.

## The server's side

The server's [`bootstrap` block](/configuration/bootstrap/) declares the mount that admits
the jobs, and names it as the one that checks a token presented with a request:

```hcl
bootstrap {
  auto_auth_path = "auth/ci/"

  auth "jwt" "ci" {
    config = {
      oidc_discovery_url = "https://token.actions.githubusercontent.com"
      bound_issuer       = "https://token.actions.githubusercontent.com"
      bound_audiences    = ["https://warden.example.com"]
      max_age            = "10m"
      token_ttl          = "10m"
    }
  }

  # and the auth "oidc" and group blocks of your people
}
```

The block owns both, so no `terraform apply` can change the way the pipeline gets in, and
lock it out. This admits the job, and grants it nothing yet.

## The provider block

One configuration serves the pipeline and your machine. In the pipeline, the provider
presents the job's token. On your machine, it uses your `warden login` session:

```hcl
variable "in_pipeline" {
  description = "True in the pipeline, which presents its token. False on a laptop: your warden login session."
  type        = bool
  default     = false
}

# No role here: the workflow sets WARDEN_ROLE, and a session has its own.
provider "warden" {
  address = "https://warden.example.com"
  jwt     = var.in_pipeline ? {} : null
}
```

With `jwt = {}`, the provider asks GitHub for the job's token, for the audience in
`WARDEN_ACTIONS_ID_TOKEN_AUDIENCE`, and asks for a new one before it expires.

The token is checked in the root, where the block's mount is. To manage a namespace
below it, set `namespace` on each resource, or work in that namespace and say where the
token is checked:

```hcl
provider "warden" {
  address        = "https://warden.example.com"
  namespace      = "team-a"
  auth_namespace = "/" # the root checks the token
  jwt            = var.in_pipeline ? {} : null
}
```

Keep Terraform's state in a remote backend, so that the pipeline and you plan from the
same state.

## Quick start: the pipeline as an administrator

Someone in `platform-admins` signs in once and registers the pipeline, so that Warden
knows what it is and who answers for it:

```bash
warden login -path=operators

warden identity entity create terraform-apply -json '{
  "description": "terraform apply, platform repository, production environment",
  "aliases": [
    { "mount": "auth/ci/", "name": "repo:example/platform:environment:production" }
  ]
}'

warden identity entity sponsor propose terraform-apply -json '{
  "group": "platform-admins"
}'

warden identity group create terraform-runners -json '{
  "type": "static",
  "description": "Pipelines that administer Warden",
  "members": ["terraform-apply"],
  "roles": ["warden-admin"]
}'
```

The alias is the `sub` claim of the job's token: a job of `example/platform` that deploys
to the `production` environment. The sponsorship is accepted at once, since whoever
proposes it is in `platform-admins`. Then the workflow:

```yaml
on:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write # lets the job ask for its token

jobs:
  apply:
    runs-on: ubuntu-latest
    environment: production # the entity claims this environment's jobs
    env:
      WARDEN_ACTIONS_ID_TOKEN_AUDIENCE: https://warden.example.com
      WARDEN_ROLE: warden-admin
      TF_VAR_in_pipeline: "true"
    steps:
      - uses: actions/checkout@v7
      - uses: hashicorp/setup-terraform@v4
      - run: terraform init
      - run: terraform apply -auto-approve
```

`warden-admin` can do everything in Warden, including grant itself any role, so whoever
can run a job in that environment controls Warden. Protect the environment with required
reviewers and the branches that may deploy to it.

## In production: roles of its own

In production, the pipeline holds a role of its own rather than a built-in one, which is
meant for people, and which an upgrade can change. A pipeline also has two identities:

| | Plan | Apply |
|---|---|---|
| When | A pull request | A push to `main`, in the `production` environment |
| `sub` | `repo:example/platform:pull_request` | `repo:example/platform:environment:production` |
| Role | `terraform-plan`: reads everything a plan refreshes | `terraform-apply`: writes, except who may do what in the root |

`warden-viewer` isn't enough to plan: it never reads a mount's own config, which a plan
refreshes.

What lets the pipeline in, and what it is granted, lives in a configuration of its own,
which only people apply, from their own session. Call it `warden-access`:

```hcl
provider "warden" {
  address = "https://warden.example.com"
}

# Everything but calling an upstream, except what decides who may do what in
# the root: the pipeline can't change its own grant.
resource "warden_policy" "terraform_apply" {
  name   = "terraform-apply"
  policy = <<-EOT
    path "*" {
      capabilities = ["create", "read", "update", "delete", "list", "patch", "scan", "sudo"]
      condition    = "!request.data_plane"
    }

    path "sys/identity/*" {
      capabilities = ["deny"]
    }

    path "sys/roles/*" {
      capabilities = ["deny"]
    }

    path "sys/policies/*" {
      capabilities = ["deny"]
    }
  EOT
}

# Reads everything a plan refreshes, mounts' own config included.
resource "warden_policy" "terraform_plan" {
  name   = "terraform-plan"
  policy = <<-EOT
    path "*" {
      capabilities = ["read", "list", "sudo"]
      condition    = "!request.data_plane && !request.path.startsWith('sys/audit-hash/')"
    }
  EOT
}

resource "warden_role" "terraform_apply" {
  name          = "terraform-apply"
  description   = "Applies the platform repository's Warden configuration."
  policies      = [warden_policy.terraform_apply.name]
  governed_only = true
}

resource "warden_role" "terraform_plan" {
  name          = "terraform-plan"
  description   = "Plans the platform repository's Warden configuration."
  policies      = [warden_policy.terraform_plan.name]
  governed_only = true
}

resource "warden_entity" "apply" {
  name        = "terraform-apply"
  description = "terraform apply, platform repository, production environment"
  aliases     = [{ mount = "auth/ci/", name = "repo:example/platform:environment:production" }]
  sponsor     = { group = "platform-admins" }
}

resource "warden_entity" "plan" {
  name        = "terraform-plan"
  description = "terraform plan, platform repository, pull requests"
  aliases     = [{ mount = "auth/ci/", name = "repo:example/platform:pull_request" }]
  sponsor     = { group = "platform-admins" }
}

resource "warden_group" "appliers" {
  name        = "terraform-appliers"
  type        = "static"
  description = "Applies Warden's configuration"
  roles       = [warden_role.terraform_apply.name]
  members     = [{ entity = warden_entity.apply.name }]
}

resource "warden_group" "planners" {
  name        = "terraform-planners"
  type        = "static"
  description = "Plans Warden's configuration"
  roles       = [warden_role.terraform_plan.name]
  members     = [{ entity = warden_entity.plan.name }]
}
```

`governed_only` grants a role only to an entity that someone answers for. A member of
`platform-admins` applies it once, and the sponsorships are accepted at once. Every
change to it later is theirs to apply too.

The pipeline's own configuration, in another repository or directory, then runs from
the workflow:

```yaml
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write # lets the job ask for its token

jobs:
  plan:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    env:
      WARDEN_ACTIONS_ID_TOKEN_AUDIENCE: https://warden.example.com
      WARDEN_ROLE: terraform-plan
      TF_VAR_in_pipeline: "true"
    steps:
      - uses: actions/checkout@v7
      - uses: hashicorp/setup-terraform@v4
      - run: terraform init
      - run: terraform plan

  apply:
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    environment: production
    env:
      WARDEN_ACTIONS_ID_TOKEN_AUDIENCE: https://warden.example.com
      WARDEN_ROLE: terraform-apply
      TF_VAR_in_pipeline: "true"
    steps:
      - uses: actions/checkout@v7
      - uses: hashicorp/setup-terraform@v4
      - run: terraform init
      - run: terraform apply -auto-approve
```

What each role is refused, it is refused by name:

```
Error: Refused

Creating policy terraform-apply-more: role "terraform-apply" may not POST
sys/policies/cbp/terraform-apply-more. Check the role's policy.
```

Once both identities are registered, [require registration](/identity/entities/#requiring-registration)
in the root. No job that isn't registered then works in Warden with its token, and people
who sign in aren't affected:

```bash
warden identity config write -json '{
  "unknown_aliases": "deny"
}'
```

Not before, since it refuses a pipeline that isn't registered yet.

## With no person at hand

A test cluster that a script creates and deletes has no one to register the pipeline. The
block can grant a role to the job's token directly: see
[With no person at hand](/deploy/#with-no-person-at-hand).

:::caution[In production, register the agent]
That grants a role to an identity that nobody answers for. Register the pipeline instead,
as above, so that it has a sponsor, who can suspend it. See
[Governing an agent](/tutorials/identity/govern-an-agent/).
:::

## Things to know

- **The `sub` must match exactly.** A GitHub repository created, renamed or transferred
  after July 15, 2026 has numeric IDs in it, such as
  `repo:example@1234/platform@5678:environment:production`. Ask GitHub for yours:
  `gh api repos/example/platform/actions/oidc/customization/sub --jq .sub_claim_prefix`.
- **A token proves no key.** Whoever holds it can use it until it expires. A role with
  `key_proof_only` can't be used from a pipeline. The provider doesn't present a client
  certificate yet.
- **A token that fails is an error.** The provider never falls back to a session.
- **A pipeline accepts no sponsorship.** An entity that the pipeline creates stays pending
  until a member of its sponsor group accepts it.
- **When an apply goes wrong,** a person repairs it from their own session. When nobody can
  sign in any more, see [Operator access](/operate/operator-access/).
