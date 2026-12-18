---
title: "Set up your first server"
description: "Four ways to start a Warden server: on a laptop, on your own machine with your data kept, for a team through its identity provider, and from a pipeline."
sidebar:
  label: First server
  order: 1
added: v0.23
---

Four paths, from a try on a laptop to a cluster that a pipeline sets up. Choose one. None of
them gives anyone a root token: you say in the server's configuration who may operate
Warden, and those people come in as themselves.

| | Choose it to | Data | Who gets in | After a restart |
|---|---|---|---|---|
| [1. On your laptop](#1-on-your-laptop) | try Warden | in memory | you, at once | everything is gone |
| [2. On your own machine](#2-on-your-own-machine) | keep what you set up, for yourself | a local directory | you, through your identity provider or with a certificate | everything is there |
| [3. For a team](#3-for-a-team) | run it in production | PostgreSQL, several nodes | people, by their groups at the identity provider | another node takes over |
| [4. For a team, from a pipeline](#4-for-a-team-from-a-pipeline) | manage Warden as code | the same as 3 | people, and your CI jobs | another node takes over |

## 1. On your laptop

```bash
docker run --rm -p 127.0.0.1:8400:8400 ghcr.io/stephnangue/warden:latest -dev
```

Sign in from another terminal, with the [`warden` binary](/install/binary/):

```bash
export WARDEN_ADDR='http://127.0.0.1:8400'
warden login
```

This is the [dev server](/concepts/dev-server/). It signs in anyone who can reach it, so
use it for nothing but a try. To see Warden govern an agent first, take the
[Getting started](/getting-started/) tour.

## Choose how people get in

Paths 2, 3 and 4 start with this choice:

| | [Your identity provider](#with-your-identity-provider) | [A certificate](#with-a-certificate) |
|---|---|---|
| Best for | a team | yourself, or a few people with no identity provider |
| How you get in | `warden login` | the CLI presents your certificate with each command |
| To add or remove someone | change their groups at the identity provider | change the server's configuration and restart |
| The server needs | nothing more | TLS, on your own machine too |

Either way, you write it down in the `bootstrap` block of the server's configuration file.
With this block the server initializes itself at its first start. It mints no root token
and prints no unseal key. The same block works on one node and on ten, and
[its reference](/configuration/bootstrap/) has every setting and rule.

### With your identity provider

Any provider that speaks OpenID Connect will do, such as Keycloak, Okta or
Microsoft Entra ID. Register Warden there once:

1. Create an application for a **public client** with PKCE, so there is no secret to keep.
2. Give it the redirect URI `http://localhost:8251/oidc/callback`.
3. Make it send the person's groups in the ID token. The example below reads them from a
   claim named `groups`.

[Your provider's page](/auth-methods/oidc/#identity-providers) has its exact settings and
the name of its groups claim, and [the OIDC auth method](/auth-methods/oidc/) what to do
when your provider needs a client secret.

Then write down who may operate Warden:

```hcl
bootstrap {
  auth "oidc" "operators" {
    config = {
      oidc_discovery_url    = "https://login.example.com"
      client_id             = "warden"
      client_auth           = "none"
      allowed_redirect_uris = ["http://localhost/oidc/callback"]
      facts                 = { groups = "idp_groups" }
    }
  }

  group "platform-admins" {
    description = "The platform team administers Warden"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
  }
}
```

It says two things: people sign in at `login.example.com`, and those in its group
`platform` are granted `warden-admin`. Everyone else can sign in and is granted nothing.
Put your own issuer, client ID and group in it.

### With a certificate

You need three things: a certificate authority (CA) of your own, a certificate for the server,
and one for each person. The server gets the files in `certs/` only. Make the CA first:

```bash
mkdir certs

openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
  -subj "/CN=warden-ca" -keyout ca.key -out certs/ca.pem
```

Then the server's certificate, with the names that people reach it by:

```bash
openssl req -newkey rsa:3072 -nodes -subj "/CN=warden" \
  -keyout certs/warden-key.pem -out warden.csr

openssl x509 -req -sha256 -days 365 -in warden.csr \
  -CA certs/ca.pem -CAkey ca.key -CAcreateserial \
  -extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1') \
  -out certs/warden.pem
```

And yours, with your name in `CN`:

```bash
openssl req -newkey rsa:3072 -nodes -subj "/CN=alice" \
  -keyout alice-key.pem -out alice.csr

openssl x509 -req -sha256 -days 90 -in alice.csr \
  -CA certs/ca.pem -CAkey ca.key -CAcreateserial -out alice.pem
```

:::caution[Keep `ca.key` away from the server]
Whoever holds it can make a certificate with your name, and administer Warden. Keep it
offline, and give each person their own key only.
:::

The listener accepts these certificates, and the block says whose is whose:

```hcl
listener "tcp" {
  address                 = "0.0.0.0:8400"
  tls_cert_file           = "/certs/warden.pem"
  tls_key_file            = "/certs/warden-key.pem"
  tls_client_ca_file      = "/certs/ca.pem"
  tls_require_client_cert = false
}

bootstrap {
  auto_auth_path = "auth/operators/"

  auth "cert" "operators" {
    config = { trusted_ca_pem = "file:///certs/ca.pem" }
  }

  group "platform-admins" {
    description = "Administers Warden"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/operators/"], cn = ["alice"] }]
  }
}
```

There is no sign-in. The CLI presents your certificate with each command:

```bash
export WARDEN_ADDR=https://127.0.0.1:8400 WARDEN_CACERT=certs/ca.pem
export WARDEN_CLIENT_CERT=alice.pem WARDEN_CLIENT_KEY=alice-key.pem
export WARDEN_ROLE=warden-admin

warden read sys/bootstrap
```

To work in the [namespaces](/concepts/namespaces/) below root, also set
`WARDEN_AUTH_NAMESPACE=/`, which says that your certificate is checked in root:

```bash
export WARDEN_AUTH_NAMESPACE=/
warden -n team-a policy list
```

Know its limits before you choose it for a team:

- **To remove someone, take their name out of the block** and restart. Their certificate is
  then refused the role. A new certificate with the same `CN` needs no change.
- **It doesn't combine with path 4** as that path is written. A server has one
  `auto_auth_path`, and the CI mount needs it too.
- **The audit log records the person as an agent**, under the name in their certificate.
- **Connect to Warden directly**, not through a proxy that ends TLS.

Two warnings of `-validate-config` are expected here: that no `oidc` mount is declared, and
that the mount admits agents. The configuration is valid.

## 2. On your own machine

One server that keeps its data in a local directory, with no database to run. Add these to
the `bootstrap` block:

```hcl
storage "pebbledb" {
  path = "/var/lib/warden/data"
}

seal "static" {
  current_key_id = "1"
  current_key    = "env://WARDEN_STATIC_SEAL_KEY"
}

listener "tcp" {
  address     = "0.0.0.0:8400"
  tls_disable = true
}

audit "file" "default" {
  options = { file_path = "/var/log/warden/audit.log" }
}
```

With a certificate, keep [its listener](#with-a-certificate) in place of this one.

[Run Warden on Docker](/deploy/docker/) has the commands that start it, and the ones that
upgrade and back it up.

This path is for one person on one machine:

- it is one node, so Warden is down while that node restarts;
- the seal key sits on the same machine as the data it protects;
- with the plain HTTP listener above, only this machine may reach it.

## 3. For a team

Several nodes on one PostgreSQL database, with TLS, and a seal key that stays in a
key-management service. Each group of people holds the role its work needs:

```hcl
bootstrap {
  auth "oidc" "operators" {
    config = {
      oidc_discovery_url    = "https://login.example.com"
      client_id             = "warden"
      client_auth           = "none"
      allowed_redirect_uris = ["http://localhost/oidc/callback"]
      facts                 = { groups = "idp_groups" }
    }
  }

  group "platform-admins" {
    description = "Administers Warden"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
  }

  group "security" {
    description = "Manages policies, roles, groups, auth methods and audit"
    roles       = ["warden-security-admin"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["security"] }]
  }

  group "engineering" {
    description = "Reads the configuration"
    roles       = ["warden-viewer"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["engineering"] }]
  }
}
```

[Built-in roles](/identity/built-in-roles/) says what each role can do. Someone who joins
the `security` group at the identity provider is granted its role at their next sign-in,
with no change in Warden.

On Kubernetes, the [Helm chart](/deploy/kubernetes/) takes this block as a value and starts
three nodes. On machines of your own, give every node the same file, with its own two
addresses:

```hcl
api_addr     = "https://{{ env "WARDEN_NODE" }}:8400"
cluster_addr = "https://{{ env "WARDEN_NODE" }}:8401"

storage "postgres" {
  connection_url = "env://WARDEN_POSTGRES_URL"
  ha_enabled     = "true"
}

seal "transit" {
  address    = "https://kms.example.com:8200"
  token      = "env://WARDEN_SEAL_TOKEN"
  key_name   = "warden-unseal"
  mount_path = "transit/"
}

listener "tcp" {
  address       = "0.0.0.0:8400"
  tls_cert_file = "/certs/warden.pem"
  tls_key_file  = "/certs/warden-key.pem"
}

audit "file" "default" {
  options = { file_path = "/var/log/warden/audit.log" }
}
```

Start the nodes in any order, or all at once: one of them initializes the cluster, and the
others join it. The [seal](/configuration/seal/) can be any type that unseals by itself,
such as AWS KMS. Choose it now, because the seal of a running cluster can't be changed.

## 4. For a team, from a pipeline

The same servers, and a CI job that configures them. The job presents the identity token
its CI system gives it, so there is no Warden token to create, store or rotate.

Add a mount that trusts the CI system, and name it as the one that admits callers who
present their own token. For GitHub Actions:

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

  # and the auth "oidc" and group blocks of path 3
}
```

This admits the job, and grants it nothing yet.

### Register the pipeline

Someone in `platform-admins` signs in once and registers the pipeline, so that Warden knows
what it is and who answers for it:

```bash
warden login -path=operators

warden identity entity create platform-deploy -json '{
  "description": "Deploys the platform repository to production",
  "aliases": [
    { "mount": "auth/ci/", "name": "repo:example/platform:environment:production" }
  ]
}'

warden identity entity sponsor propose platform-deploy -json '{
  "group": "platform-admins"
}'

warden identity group create pipelines -json '{
  "type": "static",
  "description": "Pipelines that administer Warden",
  "members": ["platform-deploy"],
  "roles": ["warden-admin"]
}'
```

The name is the `sub` claim of the job's token. Here it means: a job of `example/platform`
that deploys to the `production` environment. Protect that environment with required
reviewers, and no other job or branch can act as this pipeline.

### Call Warden from the job

```yaml
permissions:
  id-token: write

jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    env:
      WARDEN_ADDR: https://warden.example.com:8400
      WARDEN_ROLE: warden-admin
    steps:
      - name: Configure Warden
        run: |
          WARDEN_TOKEN=$(curl -fsS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://warden.example.com" | jq -r .value)
          echo "::add-mask::$WARDEN_TOKEN"
          export WARDEN_TOKEN
          warden read sys/bootstrap
```

The job needs the [`warden` binary](/install/binary/) on its path. The token is
short-lived, so a long job asks for a new one before it calls Warden again.

With Terraform, the provider asks for the token itself, and for a new one before it
expires: see [Run Terraform from a pipeline](/configuration/terraform/pipeline/).

### With no person at hand

A test cluster that a script creates and deletes has no one to register the pipeline. The
block can grant it a role directly:

```hcl
  group "deploy-pipeline" {
    description = "The production environment of example/platform"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/ci/"], sub = ["repo:example/platform:environment:production"] }]
  }
```

:::caution[In production, register the agent]
This grants a role to an identity that nobody answers for. Register the pipeline instead,
as above, so that it has a sponsor, who can suspend it. See
[Governing an agent](/tutorials/identity/govern-an-agent/).
:::

## Check it

Whichever path from 2 to 4 you took, ask the server what it made of the block. With a
certificate, leave out the first line:

```bash
warden login -path=operators
warden read sys/bootstrap -o json
```

```json
{
  "applied_at": "2026-12-17T09:06:38Z",
  "applied_by": "https://warden-1.example.com:8400",
  "applied_hash": "44fff68360a4",
  "configured": true,
  "objects": [
    {
      "kind": "auth",
      "name": "operators",
      "since": "2026-12-17T09:06:38Z",
      "status": "applied",
      "type": "oidc"
    },
    {
      "kind": "group",
      "name": "platform-admins",
      "since": "2026-12-17T09:06:38Z",
      "status": "applied"
    }
  ]
}
```

Every object should be `applied`. These go wrong most often:

- **`warning: no group grants you a role in this namespace`.** You signed in, and no rule
  matches you. Either the identity provider sends no `groups` claim, or you aren't in the
  group the rule names.
- **`no oidc auth mount at auth/oidc/`.** The mount is called `operators` here, so name it:
  `warden login -path=operators`.
- **`no group grants it to this caller`, with a certificate.** The `CN` in your certificate
  isn't the one the rule names. `openssl x509 -noout -subject -in alice.pem` shows it.
- **Nobody can sign in.** Read the server's log: the lines starting with `bootstrap:` say
  which object failed and why. An identity provider that was down is tried again by itself.

## Next

- [Add a provider](/provider-backends/), and the credential source it draws from. In
  production, [chain the credentials](/federation/credential-chaining/) from the vault you
  already have, so that Warden stores none.
- [Register your agents](/tutorials/identity/govern-an-agent/).
- [Operator access](/operate/operator-access/): what to do when nobody can sign in any
  more. Read it before you need it.
