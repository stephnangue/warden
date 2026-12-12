---
title: "Bootstrap"
description: "The bootstrap block: declare in the server's configuration who may operate Warden, so that a new cluster initializes itself and mints no root token."
added: v0.23
---

> Server config stanza: `bootstrap`

The `bootstrap` block declares who may operate Warden, and Warden applies it **every time a
node becomes active**, not only once. It holds the auth mounts that operators and pipelines
come in through, and the groups that grant them [built-in roles](/identity/built-in-roles/).

With it, a new cluster initializes itself. No root token and no unseal key is minted, so
there is none to print, store or lose. To choose a first configuration, start from
[Set up your first server](/deploy/).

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

The block needs a [seal](/configuration/seal/) that unseals by itself, which is any type but
`shamir`.

## Settings

| Block | Setting | Required | What it is |
|---|---|---|---|
| `bootstrap` | `auto_auth_path` | no | The mount that admits a caller who presents its own token or certificate, such as a CI job: `auth/<path>/` of an `auth` block below. One per cluster, and never an `oidc` mount. |
| `auth "<type>" "<path>"` | `config` | yes | The mount's configuration, with the same fields as `auth/<path>/config`: see [auth methods](/auth-methods/). |
| `group "<name>"` | `roles` | yes | Built-in roles only. |
| | `rules` | yes | Who is in the group, as in a [virtual group](/identity/groups/). Each rule names the mounts it trusts in `mount`, among those of this block, and [who comes in](#which-callers-a-group-can-trust). |
| | `description` | no | What the group is for. |
| | `metadata` | no | Labels, as text. |
| | `valid_until` | for `warden-root` | The moment the group stops granting anything, such as `2026-12-18T18:00:00Z`. At most 7 days ahead for `warden-root`. |

The block holds at most 32 groups, and 512 values across their rules. These don't count
against the limits of the root namespace.

A configuration holds one `bootstrap` block. With `--config-dir`, a second one in another
file is an error, where other blocks replace each other: a file added later can't silently
take an administrator's access away.

## Check it before a start

```bash
warden server --config=warden.hcl -validate-config
```

```
warden.hcl:21,14-28,6: error: bootstrap: auth "operators": config.client_auht: the oidc method has no such field
warden.hcl:34,19-73: error: bootstrap: group "platform-admins": rules[0].team: no mount the rule trusts publishes the fact "team"
```

It prints every mistake at once, and exits `1` if there is one. It needs no storage, no
network and no secret, so it can run in CI: a reference to a secret that isn't there is a
warning. A server makes the same checks before it starts, and refuses to start on an error.

Unlike the rest of the configuration, the block refuses a setting it doesn't know. A
misspelled `bootstrap` is refused too.

Only a running server can find out that the identity provider doesn't answer, or that a name
is taken. [`sys/bootstrap`](#what-it-came-to) reports those.

## Secrets and other references

A value can name the place to read it from:

| Form | Reads |
|---|---|
| `file:///secrets/oidc/client_secret` | the file, by its absolute path |
| `env://WARDEN_OIDC_CLIENT_SECRET` | the environment variable |

- **A secret is always a reference.** `client_secret`, `private_key` and
  `token_reviewer_jwt` are refused when they are written in the file, also by
  `{{ env "…" }}`.
- Any other value can be a reference too, such as a CA certificate:
  `oidc_discovery_ca_pem = "file:///certs/idp-ca.pem"`.
- Spaces and line breaks around the value are removed. An unset variable, a missing file
  and an empty value stop the start, and the message names them.
- Only `file://` and `env://`, in lower case, make a reference.

A secret is read again at each run, so `warden write sys/bootstrap/apply` picks up a new
one from a file. Everything else is read at the start, so it takes a restart. In a cluster,
give every node the same values.

If your identity provider needs a client secret:

```hcl
config = {
  oidc_discovery_url    = "https://login.example.com"
  client_id             = "warden"
  client_secret         = "file:///secrets/oidc/client_secret"
  allowed_redirect_uris = ["http://localhost/oidc/callback"]
  facts                 = { groups = "idp_groups" }
}
```

## What the block owns

The API refuses to change or delete what the block declares, whoever asks:

```
* group "platform-admins" is owned by the server's bootstrap block; edit the server config and restart instead
```

So the grant that makes someone an administrator can't be changed by an administrator, nor
by whoever steals their session. Everything else stays in the API: other groups, other auth
mounts, roles, policies. Reads show what the block owns with `"declarative": true`.

To change it, edit the file and restart. In a cluster, restart the nodes one at a time: the
node that becomes active applies its own file, so the change is complete once every node has
the new one.

| You remove from the file | What happens |
|---|---|
| a `group` | It is deleted, and its members lose its roles at their next request. If it sponsors entities, it is kept with no roles. |
| an `auth` block | The mount stays, with its sessions, and the API can change or delete it. Put the block back, and it is owned again, unless the API changed it meanwhile. |
| everything in the block: `bootstrap {}` | All of the above. This takes every grant back, so make sure that someone can still get in. |
| the whole `bootstrap` block | Nothing changes, and the log says so. A file that is missing by mistake doesn't lock anyone out. |

`sys/init` is closed on a server whose configuration holds the block.

## What it came to

```bash
warden read sys/bootstrap -o json
```

Each object has a status:

| Status | Meaning | What to do |
|---|---|---|
| `applied` | It is as the file says. | Nothing. Read its `warnings` if it has any. |
| `pending` | No run has reached it yet. | Wait a moment. |
| `failed` | The `error` says why. | If the identity provider was down or a file was missing, Warden tries again by itself. Otherwise fix the file. |
| `blocked` | It waits for a mount that failed. | Fix the mount. |
| `conflict` | Something with this name was made through the API, and the block never takes it over. | Delete it through the API, or use another name in the file. |
| `removed` | The file no longer holds it. | Nothing. Its `note` says whether it was deleted or released. |

After a fix that needs no new file, apply the block at once instead of waiting:

```bash
warden write sys/bootstrap/apply
```

`warden-viewer` and `warden-security-admin` can read the status. Applying takes
`warden-admin`.

The server's log tells the same story, in lines that start with `bootstrap:`. It is where to
look when nobody can sign in yet. The [audit log](/concepts/audit/) records each change the
block makes, with `"token_type": "bootstrap"`.

## Which callers a group can trust

| Mount | Who comes in | Roles a group can grant through it | What the block must say |
|---|---|---|---|
| `oidc` | people, with `warden login` | any | who, in each rule: a group, a role or a `sub`. `mount`, `kind`, `iss` and `aud` are the same for everyone, so they aren't enough |
| `jwt` | CI jobs and workloads | any but `warden-root` | the exact `sub` in each rule; `bound_issuer`, `bound_audiences`, `max_age`, and a `token_ttl` no longer than `max_age` |
| `kubernetes` | pods | any but `warden-root` | the exact `username` in each rule; `bound_audiences`, `max_age`, and a `token_ttl` no longer than `max_age` |
| `cert` | whoever holds a client certificate | any | the exact `cn` in each rule, or the `uri_san` or `serial` that `alias_name_source` names; with several CAs in the mount, the `ca` too |

- A group can grant a role through a `jwt`, `kubernetes` or `cert` mount only when
  `auto_auth_path` names that mount.
- `spiffe` can't be declared here: its trust domains are configured through the API.
- An identity provider that a group trusts must be reached over `https`.
- `warden-admin`, `warden-security-admin` and `warden-provider-admin` need an `oidc` mount
  whose tickets are bound to a key, which is the default.

:::caution[In production, register the agent]
A group that names a workload directly grants a role to an identity nobody answers for.
Declare the mount, then [register the pipeline](/deploy/#register-the-pipeline) as an entity
with a sponsor. An entity's roles come from its static groups only, so claiming an identity
that a group of the block names ends that grant, and needs `-force`.
:::

## On a cluster that already runs

The block can be added to a cluster that was initialized by hand. It leaves everything the
cluster has alone, so give its mounts and groups names that aren't taken.
[Operator access](/operate/operator-access/#leave-the-root-token-behind) has the steps, up to
revoking the root token.

Don't let a node older than v0.23.0 take part in the first start of a new cluster. It ignores
the block, so it waits for `warden operator init`, and gives a root token to whoever runs it.

## See Also

- [Set up your first server](/deploy/) — complete configurations to start from.
- [Operator access](/operate/operator-access/) — when nobody can sign in, and the root token.
- [Built-in roles](/identity/built-in-roles/) — what each role can do.
- [Groups](/identity/groups/) — how rules match.
